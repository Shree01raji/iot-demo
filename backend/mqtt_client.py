import os, json, time, logging
from datetime import datetime, timezone
import paho.mqtt.client as mqtt
from psycopg2 import pool
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Logger setup
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("mqtt-client")

# MQTT Config
MQTT_BROKER = os.getenv("MQTT_BROKER")
MQTT_PORT   = int(os.getenv("MQTT_PORT", 1883))
MQTT_TOPIC  = os.getenv("MQTT_TOPIC")

# Database Config
DB_URL = os.getenv("DATABASE_URL").replace("postgresql+asyncpg://", "postgresql://")

# PostgreSQL connection pool
pg_pool = pool.SimpleConnectionPool(2, 20, DB_URL)

def get_pg():
    conn = pg_pool.getconn()
    if not conn:
        raise Exception("DB pool exhausted")
    return conn

def release_pg(conn):
    pg_pool.putconn(conn)

# Create DB table once at startup
try:
    conn = get_pg()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS cleanroom_logs (
      id SERIAL PRIMARY KEY,
      particles INT NOT NULL,
      temperature REAL NOT NULL,
      humidity REAL NOT NULL,
      pressure REAL NOT NULL,
      door_status TEXT NOT NULL,
      user_id TEXT NOT NULL,
      attack_status TEXT NOT NULL DEFAULT 'NORMAL',
      timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """)
    conn.commit()
    cur.close()
    release_pg(conn)
    logger.info("PostgreSQL table initialized ✔")
except Exception as e:
    logger.error(f"DB Init failed: {e}")

# MQTT Client setup
mqtt_client = mqtt.Client(client_id="cleanroom-backend-subscriber", protocol=mqtt.MQTTv5)

# MQTT Callbacks
def on_connect(client, userdata, flags, reasonCode, properties=None):
    if reasonCode == 0:
        logger.info("MQTT Broker Connected ✔")
        client.subscribe(MQTT_TOPIC)
        logger.info(f"Subscribed to topic: {MQTT_TOPIC}")
    else:
        logger.error(f"MQTT connection failed with code: {reasonCode}")

def on_message(client, userdata, msg):
    try:
        data = json.loads(msg.payload.decode())
        logger.info("📥 Incoming MQTT data")
        print(json.dumps(data, indent=2))

        # Insert into PostgreSQL in real time
        conn = get_pg()
        cur = conn.cursor()
        
        # Parse timestamp with timezone handling
        timestamp_str = data.get("timestamp", "")
        if timestamp_str:
            try:
                if timestamp_str.endswith('Z'):
                    timestamp_str = timestamp_str[:-1] + '+00:00'
                dt = datetime.fromisoformat(timestamp_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
            except Exception as e:
                logger.warning(f"Timestamp parse error: {e}, using current time")
                dt = datetime.now(timezone.utc)
        else:
            dt = datetime.now(timezone.utc)
        
        cur.execute("""
        INSERT INTO cleanroom_logs (particles, temperature, humidity, pressure, door_status, user_id, attack_status, timestamp)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s);
        """, (
            data["particles"],
            data["temperature"],
            data["humidity"],
            data["pressure"],
            data["door_status"],
            data["user_id"],
            data.get("attack_status","NORMAL"),
            dt
        ))
        conn.commit()
        cur.close()
        release_pg(conn)
        logger.info("DB Inserted ✔")

        # Security anomaly check hooks (optional extension)
        if data["attack_status"] == "CYBER_ATTACK":
            logger.warning("🚨 Security Alert: Attack event received!")

    except Exception as e:
        logger.error(f"MQTT Message processing failed: {e}")

# Assign callbacks
mqtt_client.on_connect = on_connect
mqtt_client.on_message = on_message

# Connect to MQTT broker with auto-retry
while True:
    try:
        mqtt_client.connect(MQTT_BROKER, MQTT_PORT, 60)
        mqtt_client.loop_start()
        logger.info("MQTT listener active and running real time ⚡")
        break
    except Exception as e:
        logger.error(f"MQTT Connection Failed: {e} — retrying in 3s")
        time.sleep(3)

logger.info("System is now listening for MQTT data in REAL TIME ⚡🚀")
