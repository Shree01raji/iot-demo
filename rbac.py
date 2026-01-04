"""
Role-Based Access Control (RBAC) System
Implements user authentication, roles, and permissions for the IoT Cleanroom System
"""
import os
import jwt
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Set
from enum import Enum
from functools import wraps
from fastapi import HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.context import CryptContext
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("RBAC")

# Security Configuration
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = 24

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# HTTP Bearer token security
security = HTTPBearer()

# Role Definitions
class Role(str, Enum):
    """System roles with hierarchical permissions"""
    ADMIN = "admin"           # Full system access
    OPERATOR = "operator"     # Can manage sensors and view all data
    TECHNICIAN = "technician" # Can view data and manage alerts
    VIEWER = "viewer"         # Read-only access
    GUEST = "guest"           # Limited read access

# Permission Definitions
class Permission(str, Enum):
    """Granular permissions"""
    # Data access
    VIEW_DATA = "view_data"
    VIEW_ALERTS = "view_alerts"
    VIEW_STATS = "view_stats"
    EXPORT_DATA = "export_data"
    
    # System management
    MANAGE_SENSORS = "manage_sensors"
    MANAGE_USERS = "manage_users"
    MANAGE_ROLES = "manage_roles"
    MANAGE_SETTINGS = "manage_settings"
    
    # Security
    VIEW_SECURITY_LOGS = "view_security_logs"
    MANAGE_BACKUPS = "manage_backups"
    CONFIGURE_ALERTS = "configure_alerts"
    
    # WebSocket
    WEBSOCKET_CONNECT = "websocket_connect"

# Role-Permission Mapping
ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.ADMIN: {
        Permission.VIEW_DATA,
        Permission.VIEW_ALERTS,
        Permission.VIEW_STATS,
        Permission.EXPORT_DATA,
        Permission.MANAGE_SENSORS,
        Permission.MANAGE_USERS,
        Permission.MANAGE_ROLES,
        Permission.MANAGE_SETTINGS,
        Permission.VIEW_SECURITY_LOGS,
        Permission.MANAGE_BACKUPS,
        Permission.CONFIGURE_ALERTS,
        Permission.WEBSOCKET_CONNECT,
    },
    Role.OPERATOR: {
        Permission.VIEW_DATA,
        Permission.VIEW_ALERTS,
        Permission.VIEW_STATS,
        Permission.EXPORT_DATA,
        Permission.MANAGE_SENSORS,
        Permission.CONFIGURE_ALERTS,
        Permission.WEBSOCKET_CONNECT,
    },
    Role.TECHNICIAN: {
        Permission.VIEW_DATA,
        Permission.VIEW_ALERTS,
        Permission.VIEW_STATS,
        Permission.CONFIGURE_ALERTS,
        Permission.WEBSOCKET_CONNECT,
    },
    Role.VIEWER: {
        Permission.VIEW_DATA,
        Permission.VIEW_ALERTS,
        Permission.VIEW_STATS,
        Permission.WEBSOCKET_CONNECT,
    },
    Role.GUEST: {
        Permission.VIEW_DATA,
        Permission.VIEW_STATS,
    },
}

class User:
    """User model with role and permissions"""
    def __init__(self, username: str, role: Role, user_id: Optional[str] = None):
        self.user_id = user_id or username
        self.username = username
        self.role = role
        self.permissions = ROLE_PERMISSIONS.get(role, set())
        self.created_at = datetime.now(timezone.utc)
    
    def has_permission(self, permission: Permission) -> bool:
        """Check if user has a specific permission"""
        return permission in self.permissions
    
    def has_any_permission(self, permissions: List[Permission]) -> bool:
        """Check if user has any of the specified permissions"""
        return any(perm in self.permissions for perm in permissions)
    
    def has_all_permissions(self, permissions: List[Permission]) -> bool:
        """Check if user has all of the specified permissions"""
        return all(perm in self.permissions for perm in permissions)
    
    def to_dict(self) -> Dict:
        """Convert user to dictionary"""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "role": self.role.value,
            "permissions": [p.value for p in self.permissions],
            "created_at": self.created_at.isoformat()
        }

class RBACManager:
    """Manages RBAC operations including authentication and authorization"""
    
    def __init__(self):
        self.users: Dict[str, User] = {}
        self.user_passwords: Dict[str, str] = {}  # In production, use database
        self._initialize_default_users()
    
    def _initialize_default_users(self):
        """Initialize default users for testing"""
        default_users = [
            ("admin", "admin123", Role.ADMIN),
            ("operator", "operator123", Role.OPERATOR),
            ("technician", "tech123", Role.TECHNICIAN),
            ("viewer", "viewer123", Role.VIEWER),
            ("guest", "guest123", Role.GUEST),
        ]
        
        for username, password, role in default_users:
            self.create_user(username, password, role)
            logger.info(f"Created default user: {username} with role: {role.value}")
    
    def hash_password(self, password: str) -> str:
        """Hash a password"""
        return pwd_context.hash(password)
    
    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verify a password against its hash"""
        return pwd_context.verify(plain_password, hashed_password)
    
    def create_user(self, username: str, password: str, role: Role) -> User:
        """Create a new user"""
        if username in self.users:
            raise ValueError(f"User {username} already exists")
        
        hashed_password = self.hash_password(password)
        user = User(username, role, user_id=f"user_{len(self.users) + 1}")
        
        self.users[username] = user
        self.user_passwords[username] = hashed_password
        
        logger.info(f"Created user: {username} with role: {role.value}")
        return user
    
    def authenticate_user(self, username: str, password: str) -> Optional[User]:
        """Authenticate a user and return User object if valid"""
        if username not in self.users:
            logger.warning(f"Authentication failed: User {username} not found")
            return None
        
        hashed_password = self.user_passwords.get(username)
        if not hashed_password or not self.verify_password(password, hashed_password):
            logger.warning(f"Authentication failed: Invalid password for {username}")
            return None
        
        logger.info(f"User {username} authenticated successfully")
        return self.users[username]
    
    def generate_token(self, user: User) -> str:
        """Generate JWT token for user"""
        payload = {
            "sub": user.username,
            "user_id": user.user_id,
            "role": user.role.value,
            "permissions": [p.value for p in user.permissions],
            "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS),
            "iat": datetime.now(timezone.utc),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=JWT_ALGORITHM)
        return token
    
    def verify_token(self, token: str) -> Optional[Dict]:
        """Verify and decode JWT token"""
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGORITHM])
            return payload
        except jwt.ExpiredSignatureError:
            logger.warning("Token has expired")
            return None
        except jwt.InvalidTokenError as e:
            logger.warning(f"Invalid token: {e}")
            return None
    
    def get_user_from_token(self, token: str) -> Optional[User]:
        """Get User object from JWT token"""
        payload = self.verify_token(token)
        if not payload:
            return None
        
        username = payload.get("sub")
        if username and username in self.users:
            return self.users[username]
        return None
    
    def get_user(self, username: str) -> Optional[User]:
        """Get user by username"""
        return self.users.get(username)
    
    def update_user_role(self, username: str, new_role: Role) -> bool:
        """Update user's role"""
        if username not in self.users:
            return False
        
        self.users[username].role = new_role
        self.users[username].permissions = ROLE_PERMISSIONS.get(new_role, set())
        logger.info(f"Updated user {username} role to {new_role.value}")
        return True
    
    def list_users(self) -> List[Dict]:
        """List all users"""
        return [user.to_dict() for user in self.users.values()]

# Global RBAC manager instance
rbac_manager = RBACManager()

# FastAPI Dependencies
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
) -> User:
    """FastAPI dependency to get current authenticated user"""
    token = credentials.credentials
    user = rbac_manager.get_user_from_token(token)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return user

def require_permission(permission: Permission):
    """Decorator to require a specific permission"""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # Get user from kwargs or dependencies
            user = kwargs.get("current_user")
            if not user:
                # Try to get from dependencies
                for arg in args:
                    if isinstance(arg, User):
                        user = arg
                        break
            
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required"
                )
            
            if not user.has_permission(permission):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission denied: {permission.value} required"
                )
            
            return await func(*args, **kwargs)
        return wrapper
    return decorator

def require_role(role: Role):
    """Decorator to require a specific role"""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            user = kwargs.get("current_user")
            if not user:
                for arg in args:
                    if isinstance(arg, User):
                        user = arg
                        break
            
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required"
                )
            
            if user.role != role:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role {role.value} required"
                )
            
            return await func(*args, **kwargs)
        return wrapper
    return decorator

def require_any_role(roles: List[Role]):
    """Decorator to require any of the specified roles"""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            user = kwargs.get("current_user")
            if not user:
                for arg in args:
                    if isinstance(arg, User):
                        user = arg
                        break
            
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required"
                )
            
            if user.role not in roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"One of these roles required: {[r.value for r in roles]}"
                )
            
            return await func(*args, **kwargs)
        return wrapper
    return decorator

# Helper function for FastAPI dependency injection
def require_permission_dep(permission: Permission):
    """FastAPI dependency that requires a specific permission"""
    async def permission_checker(current_user: User = Depends(get_current_user)) -> User:
        if not current_user.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission.value} required"
            )
        return current_user
    return permission_checker

def require_role_dep(role: Role):
    """FastAPI dependency that requires a specific role"""
    async def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role != role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {role.value} required"
            )
        return current_user
    return role_checker

if __name__ == "__main__":
    # Test RBAC system
    print("Testing RBAC System")
    print("=" * 50)
    
    # Test authentication
    user = rbac_manager.authenticate_user("admin", "admin123")
    if user:
        print(f"✅ Authenticated: {user.username} ({user.role.value})")
        token = rbac_manager.generate_token(user)
        print(f"✅ Token generated: {token[:50]}...")
        
        # Test token verification
        payload = rbac_manager.verify_token(token)
        if payload:
            print(f"✅ Token verified: {payload['sub']} ({payload['role']})")
        
        # Test permissions
        print(f"✅ Has VIEW_DATA: {user.has_permission(Permission.VIEW_DATA)}")
        print(f"✅ Has MANAGE_USERS: {user.has_permission(Permission.MANAGE_USERS)}")
    
    # Test viewer role
    viewer = rbac_manager.authenticate_user("viewer", "viewer123")
    if viewer:
        print(f"\n✅ Viewer authenticated: {viewer.username}")
        print(f"✅ Has VIEW_DATA: {viewer.has_permission(Permission.VIEW_DATA)}")
        print(f"❌ Has MANAGE_USERS: {viewer.has_permission(Permission.MANAGE_USERS)}")

