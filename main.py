import os
import json
import logging
from datetime import datetime, date
from typing import List, Any, Dict, Optional
import asyncio
import queue
from decimal import Decimal

import psycopg2
from psycopg2 import pool
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy import text
from pydantic import BaseModel

# Import RBAC system
from rbac import (
    rbac_manager, 
    get_current_user, 
    require_permission_dep, 
    require_role_dep,
    User, 
    Role, 
    Permission
)

# Load .env config
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", 2.0))  # Poll database every N seconds
REPLAY_MODE = os.getenv("REPLAY_MODE", "true").lower() == "true"  # Replay existing data continuously
REPLAY_INTERVAL = float(os.getenv("REPLAY_INTERVAL", 5.0))  # Seconds between replay records

TEMP_MIN = float(os.getenv("ALERT_TEMP_MIN", 18))
TEMP_MAX = float(os.getenv("ALERT_TEMP_MAX", 25))
HUMIDITY_MIN = float(os.getenv("ALERT_HUMIDITY_MIN", 40))
HUMIDITY_MAX = float(os.getenv("ALERT_HUMIDITY_MAX", 60))
PRESSURE_MIN = float(os.getenv("ALERT_PRESSURE_MIN", 8))
PRESSURE_MAX = float(os.getenv("ALERT_PRESSURE_MAX", 20))
PARTICLE_LIMIT = float(os.getenv("ALERT_PARTICLE_LIMIT", 300))

# Logging setup
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("CleanroomBackend")

# PostgreSQL connection pool for sync operations
pg_pool = pool.SimpleConnectionPool(1, 20, DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://"))

def get_pg_conn():
    conn = pg_pool.getconn()
    if not conn:
        raise HTTPException(status_code=500, detail="Database connection pool error")
    return conn

def release_pg_conn(conn):
    pg_pool.putconn(conn)

# Helper function to serialize datetime and Decimal objects to JSON
def serialize_datetime(obj: Any) -> Any:
    """Convert datetime and Decimal objects to JSON-serializable formats"""
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif isinstance(obj, date):
        return obj.isoformat()
    elif isinstance(obj, Decimal):
        return float(obj)  # Convert Decimal to float for JSON
    elif isinstance(obj, (int, float, str, bool, type(None))):
        return obj  # Already JSON serializable
    elif isinstance(obj, dict):
        return {key: serialize_datetime(value) for key, value in obj.items()}
    elif isinstance(obj, list):
        return [serialize_datetime(item) for item in obj]
    elif hasattr(obj, '_mapping'):  # Handle Row objects from SQLAlchemy
        return {key: serialize_datetime(value) for key, value in obj._mapping.items()}
    else:
        return obj

# Async SQLAlchemy setup for API endpoints
engine = create_async_engine(DATABASE_URL, echo=False)
SessionLocal = sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

async def get_db():
    async with SessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

# Initialize DB table + indexes
async def init_db():
    async with engine.begin() as conn:
        await conn.execute(text("""
        CREATE TABLE IF NOT EXISTS cleanroom_logs (
            id SERIAL PRIMARY KEY,
            particles INT,
            temperature FLOAT,
            humidity FLOAT,
            pressure FLOAT,
            door_status TEXT,
            user_id TEXT,
            attack_status TEXT,
            timestamp TIMESTAMP
        );
        """))
        await conn.execute(text("CREATE INDEX IF NOT EXISTS idx_cleanroom_time ON cleanroom_logs(timestamp DESC);"))
        await conn.execute(text("CREATE INDEX IF NOT EXISTS idx_cleanroom_temp ON cleanroom_logs(temperature);"))
        await conn.execute(text("CREATE INDEX IF NOT EXISTS idx_cleanroom_humidity ON cleanroom_logs(humidity);"))
        await conn.execute(text("CREATE INDEX IF NOT EXISTS idx_cleanroom_pressure ON cleanroom_logs(pressure);"))
        await conn.execute(text("CREATE INDEX IF NOT EXISTS idx_cleanroom_attack ON cleanroom_logs(attack_status);"))

    logger.info("Database ready")

# Active WebSocket connections
ws_clients: List[WebSocket] = []

# Queue for WebSocket broadcasts
ws_queue = queue.Queue()

# Track last processed record ID
last_processed_id = 0

async def ws_broadcast(message: str):
    """Broadcast message to all connected WebSocket clients"""
    dead = []
    for ws in ws_clients:
        try:
            await ws.send_text(message)
        except:
            dead.append(ws)
    for ws in dead:
        ws_clients.remove(ws)

# Background task to poll database for new records
async def database_poller():
    """Poll database for new records and broadcast via WebSocket"""
    global last_processed_id
    
    # Initialize last_processed_id
    try:
        conn = get_pg_conn()
        cur = conn.cursor()
        
        if REPLAY_MODE:
            # In replay mode, start from the beginning
            cur.execute("SELECT COALESCE(MIN(id), 0) FROM cleanroom_logs;")
            last_processed_id = cur.fetchone()[0] or 0
            logger.info(f"🔄 REPLAY MODE: Starting from record ID {last_processed_id}")
            logger.info(f"📊 Replaying existing data every {REPLAY_INTERVAL} seconds...")
        else:
            # Normal mode: start from latest record
            cur.execute("SELECT COALESCE(MAX(id), 0) FROM cleanroom_logs;")
            last_processed_id = cur.fetchone()[0] or 0
            logger.info(f"✅ Starting database poller from record ID {last_processed_id}")
            logger.info(f"📊 Polling every {POLL_INTERVAL} seconds for new records...")
        
        cur.close()
        release_pg_conn(conn)
    except Exception as e:
        logger.error(f"Error initializing database poller: {e}")
        last_processed_id = 0
    
    while True:
        try:
            conn = get_pg_conn()
            cur = conn.cursor()
            
            if REPLAY_MODE:
                # Replay mode: process records one at a time in sequence
                cur.execute("""
                    SELECT id, particles, temperature, humidity, pressure, door_status, user_id, attack_status, timestamp
                    FROM cleanroom_logs
                    WHERE id >= %s
                    ORDER BY id ASC
                    LIMIT 1;
                """, (last_processed_id + 1,))
            else:
                # Normal mode: get all new records since last poll
                cur.execute("""
                    SELECT id, particles, temperature, humidity, pressure, door_status, user_id, attack_status, timestamp
                    FROM cleanroom_logs
                    WHERE id > %s
                    ORDER BY id ASC
                    LIMIT 50;
                """, (last_processed_id,))
            
            rows = cur.fetchall()
            
            if rows:
                logger.info(f"📥 Found {len(rows)} new records")
                
                for row in rows:
                    record_id, particles, temperature, humidity, pressure, door_status, user_id, attack_status, timestamp = row
                    
                    # Update last processed ID
                    last_processed_id = record_id
                    
                    # Format data
                    temp = float(temperature)
                    hum = float(humidity)
                    press = float(pressure)
                    parts = particles
                    
                    # Check for alerts and add alert flags
                    temp_alert = not (TEMP_MIN <= temp <= TEMP_MAX)
                    hum_alert = not (HUMIDITY_MIN <= hum <= HUMIDITY_MAX)
                    press_alert = not (PRESSURE_MIN <= press <= PRESSURE_MAX)
                    particle_alert = parts > PARTICLE_LIMIT
                    security_alert = attack_status == "CYBER_ATTACK"
                    has_alert = temp_alert or hum_alert or press_alert or particle_alert or security_alert
                    
                    data = {
                        "particles": parts,
                        "temperature": temp,
                        "humidity": hum,
                        "pressure": press,
                        "door_status": door_status,
                        "user_id": user_id,
                        "attack_status": attack_status,
                        "timestamp": timestamp.isoformat() if isinstance(timestamp, datetime) else str(timestamp),
                        # Alert flags for frontend
                        "alerts": {
                            "temperature": temp_alert,
                            "humidity": hum_alert,
                            "pressure": press_alert,
                            "particles": particle_alert,
                            "security": security_alert,
                            "has_alert": has_alert
                        }
                    }
                    
                    # Log alerts
                    if temp_alert:
                        logger.warning(f"🚨 ALERT: Temperature {temp}°C out of range [{TEMP_MIN}-{TEMP_MAX}]!")
                    
                    if hum_alert:
                        logger.warning(f"🚨 ALERT: Humidity {hum}% out of range [{HUMIDITY_MIN}-{HUMIDITY_MAX}]!")
                    
                    if press_alert:
                        logger.warning(f"🚨 ALERT: Pressure {press}Pa out of range [{PRESSURE_MIN}-{PRESSURE_MAX}]!")
                    
                    if particle_alert or security_alert:
                        logger.error(f"🛡 SECURITY ALERT: System under attack or high particles! (attack: {attack_status}, particles: {parts})")
                    
                    # Queue WebSocket broadcast
                    try:
                        ws_queue.put_nowait(json.dumps(data))
                    except Exception as e:
                        logger.error(f"WebSocket queue error: {e}")
            
            cur.close()
            release_pg_conn(conn)
            
            # In replay mode, wait between records; in normal mode, wait for next poll
            sleep_time = REPLAY_INTERVAL if REPLAY_MODE else POLL_INTERVAL
            await asyncio.sleep(sleep_time)
            
        except Exception as e:
            logger.error(f"Database poller error: {e}")
            try:
                release_pg_conn(conn)
            except:
                pass
            
            await asyncio.sleep(POLL_INTERVAL)

# Background task to process WebSocket broadcasts
async def ws_broadcast_worker():
    """Process WebSocket broadcasts from the queue"""
    while True:
        try:
            try:
                message = ws_queue.get_nowait()
                await ws_broadcast(message)
            except queue.Empty:
                await asyncio.sleep(0.1)
                continue
        except Exception as e:
            logger.error(f"WebSocket broadcast worker error: {e}")
            await asyncio.sleep(0.1)

# Pydantic models for API requests
class LoginRequest(BaseModel):
    username: str
    password: str

class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str

class UpdateUserRoleRequest(BaseModel):
    username: str
    role: str

# API Routes
app = FastAPI(title="Cleanroom IoT Real-Time API")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve frontend static files
if os.path.exists("frontend"):
    try:
        app.mount("/static", StaticFiles(directory="frontend"), name="static")
        @app.get("/")
        async def read_root():
            from fastapi.responses import FileResponse
            return FileResponse("frontend/index.html")
        
        # Serve DDU interface
        @app.get("/ddu")
        async def ddu_interface():
            from fastapi.responses import FileResponse
            if os.path.exists("ddu_interface.html"):
                return FileResponse("ddu_interface.html")
            else:
                raise HTTPException(status_code=404, detail="DDU interface not found")
        
        # Serve main dashboard (new enterprise version)
        @app.get("/dashboard")
        async def dashboard():
            from fastapi.responses import FileResponse
            return FileResponse("frontend/index.html")
    except Exception as e:
        logger.warning(f"Frontend serving error: {e}")
else:
    logger.warning("Frontend directory not found - dashboard not available")

@app.on_event("startup")
async def startup_event():
    """Initialize database and start background tasks"""
    try:
        await init_db()
        logger.info("✅ Database initialized")
    except Exception as e:
        logger.warning(f"DB init warning (may already exist): {e}")
    
    # Start background tasks
    asyncio.create_task(database_poller())
    logger.info("✅ Database poller started")
    
    asyncio.create_task(ws_broadcast_worker())
    logger.info("✅ WebSocket broadcast worker started")

# Authentication endpoints
@app.post("/api/auth/login")
async def login(credentials: LoginRequest):
    """Authenticate user and return JWT token"""
    user = rbac_manager.authenticate_user(credentials.username, credentials.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )
    
    token = rbac_manager.generate_token(user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_dict()
    }

@app.get("/api/auth/me")
async def get_current_user_info(current_user: User = Depends(get_current_user)):
    """Get current authenticated user information"""
    return current_user.to_dict()

# User management endpoints (Admin only)
@app.get("/api/users")
async def list_users(current_user: User = Depends(require_role_dep(Role.ADMIN))):
    """List all users (Admin only)"""
    return rbac_manager.list_users()

@app.post("/api/users")
async def create_user(
    user_data: CreateUserRequest,
    current_user: User = Depends(require_role_dep(Role.ADMIN))
):
    """Create a new user (Admin only)"""
    try:
        role = Role(user_data.role)
        user = rbac_manager.create_user(user_data.username, user_data.password, role)
        return {"message": "User created successfully", "user": user.to_dict()}
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@app.put("/api/users/{username}/role")
async def update_user_role(
    username: str,
    role_data: UpdateUserRoleRequest,
    current_user: User = Depends(require_role_dep(Role.ADMIN))
):
    """Update user role (Admin only)"""
    try:
        new_role = Role(role_data.role)
        if rbac_manager.update_user_role(username, new_role):
            return {"message": f"User {username} role updated to {new_role.value}"}
        else:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@app.get("/health")
async def health_check():
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        
        # Check database connection
        conn = get_pg_conn()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM cleanroom_logs;")
        count = cur.fetchone()[0]
        cur.close()
        release_pg_conn(conn)
        
        return {
            "status": "ok",
            "database_connected": True,
            "total_records": count,
            "last_processed_id": last_processed_id
        }
    except Exception as e:
        return {"status": "error", "error": str(e)}

@app.get("/logs")
async def get_logs(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission_dep(Permission.VIEW_DATA))
):
    try:
        result = await db.execute(text("SELECT * FROM cleanroom_logs ORDER BY timestamp DESC LIMIT 200;"))
        rows = result.fetchall()
        # Serialize datetime objects to ISO format strings
        data = [serialize_datetime(row) for row in rows]
        return JSONResponse(data)
    except Exception as e:
        logger.error(f"Error fetching logs: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Error fetching logs: {str(e)}")

@app.get("/alerts")
async def get_alerts(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission_dep(Permission.VIEW_ALERTS))
):
    try:
        query = text("""
            SELECT * FROM cleanroom_logs
            WHERE temperature < :tmin OR temperature > :tmax
               OR humidity < :hmin OR humidity > :hmax
               OR pressure < :pmin OR pressure > :pmax
               OR attack_status = 'CYBER_ATTACK'
               OR particles > :plimit
            ORDER BY timestamp DESC LIMIT 100
        """).bindparams(
            tmin=TEMP_MIN,
            tmax=TEMP_MAX,
            hmin=HUMIDITY_MIN,
            hmax=HUMIDITY_MAX,
            pmin=PRESSURE_MIN,
            pmax=PRESSURE_MAX,
            plimit=PARTICLE_LIMIT
        )
        result = await db.execute(query)
        rows = result.fetchall()
        # Serialize datetime objects to ISO format strings
        data = [serialize_datetime(row) for row in rows]
        return JSONResponse(data)
    except Exception as e:
        logger.error(f"Error fetching alerts: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Error fetching alerts: {str(e)}")

@app.get("/stats")
async def get_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission_dep(Permission.VIEW_STATS))
):
    """Get summary statistics"""
    try:
        result = await db.execute(text("""
        SELECT 
            COUNT(*) as total_records,
            AVG(temperature) as avg_temperature,
            AVG(humidity) as avg_humidity,
            AVG(pressure) as avg_pressure,
            AVG(particles) as avg_particles,
            MAX(timestamp) as latest_timestamp
        FROM cleanroom_logs;
        """))
        row = result.fetchone()
        # Serialize datetime objects to ISO format strings
        data = serialize_datetime(row) if row else {}
        return JSONResponse(data)
    except Exception as e:
        logger.error(f"Error fetching stats: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Error fetching stats: {str(e)}")

# Helper function to get latest record from database
async def get_latest_record():
    """Get the latest record from database for new WebSocket connections"""
    try:
        conn = get_pg_conn()
        cur = conn.cursor()
        cur.execute("""
            SELECT id, particles, temperature, humidity, pressure, door_status, user_id, attack_status, timestamp
            FROM cleanroom_logs
            ORDER BY timestamp DESC
            LIMIT 1;
        """)
        row = cur.fetchone()
        cur.close()
        release_pg_conn(conn)
        
        if row:
            record_id, particles, temperature, humidity, pressure, door_status, user_id, attack_status, timestamp = row
            
            temp = float(temperature)
            hum = float(humidity)
            press = float(pressure)
            parts = particles
            
            # Check for alerts
            temp_alert = not (TEMP_MIN <= temp <= TEMP_MAX)
            hum_alert = not (HUMIDITY_MIN <= hum <= HUMIDITY_MAX)
            press_alert = not (PRESSURE_MIN <= press <= PRESSURE_MAX)
            particle_alert = parts > PARTICLE_LIMIT
            security_alert = attack_status == "CYBER_ATTACK"
            has_alert = temp_alert or hum_alert or press_alert or particle_alert or security_alert
            
            return {
                "particles": parts,
                "temperature": temp,
                "humidity": hum,
                "pressure": press,
                "door_status": door_status,
                "user_id": user_id,
                "attack_status": attack_status,
                "timestamp": timestamp.isoformat() if isinstance(timestamp, datetime) else str(timestamp),
                "alerts": {
                    "temperature": temp_alert,
                    "humidity": hum_alert,
                    "pressure": press_alert,
                    "particles": particle_alert,
                    "security": security_alert,
                    "has_alert": has_alert
                }
            }
        return None
    except Exception as e:
        logger.error(f"Error getting latest record: {e}")
        return None

# WebSocket for dashboard real time
@app.websocket("/ws/cleanroom")
async def ws_endpoint(ws: WebSocket, token: Optional[str] = None):
    """WebSocket endpoint with optional authentication"""
    await ws.accept()
    
    # Optional authentication check
    user = None
    if token:
        try:
            user = rbac_manager.get_user_from_token(token)
            if user and not user.has_permission(Permission.WEBSOCKET_CONNECT):
                await ws.close(code=status.WS_1008_POLICY_VIOLATION)
                logger.warning(f"WebSocket connection denied for {user.username}: Missing permission")
                return
        except Exception as e:
            logger.warning(f"WebSocket authentication error: {e}")
    
    ws_clients.append(ws)
    username = user.username if user else "anonymous"
    logger.info(f"Dashboard connected ⚡ (User: {username})")
    
    # Send latest record immediately when client connects
    try:
        latest = await get_latest_record()
        if latest:
            await ws.send_text(json.dumps(latest))
            logger.info("📤 Sent latest record to new client")
    except Exception as e:
        logger.error(f"Error sending initial data: {e}")

    try:
        while True:
            await ws.receive_text()  # keeps alive
    except WebSocketDisconnect:
        if ws in ws_clients:
            ws_clients.remove(ws)
        logger.info("Dashboard disconnected")

# Run the server
if __name__ == "__main__":
    import uvicorn
    logger.info("🚀 Starting Cleanroom IoT Backend Server...")
    logger.info("📊 Using PostgreSQL database (no MQTT)")
    uvicorn.run(app, host="0.0.0.0", port=8000)
