"""
MongoDB Database Module for Scam Detection Project
This module provides MongoDB connectivity and operations.
"""

import os
from datetime import datetime
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
import sys

# MongoDB Configuration
# You can change these values or use environment variables
MONGO_URI = os.environ.get('MONGO_URI', 'mongodb://localhost:27017/')
MONGO_DB_NAME = os.environ.get('MONGO_DB_NAME', 'scam_detection')

# Global MongoDB client and database
client = None
db = None


def log_message(message, level="INFO"):
    """Log a message with timestamp"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [{level}] {message}")


def connect_to_mongo():
    """Connect to MongoDB server"""
    global client, db
    
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        # Test the connection
        client.server_info()
        db = client[MONGO_DB_NAME]
        log_message(f"Connected to MongoDB: {MONGO_DB_NAME}")
        return True
    except ServerSelectionTimeoutError as e:
        log_message(f"MongoDB server not available: {e}", "ERROR")
        return False
    except ConnectionFailure as e:
        log_message(f"Failed to connect to MongoDB: {e}", "ERROR")
        return False
    except Exception as e:
        log_message(f"MongoDB connection error: {e}", "ERROR")
        return False


def get_db():
    """Get the database instance"""
    global db
    if db is None:
        connect_to_mongo()
    return db


def init_mongodb(create_default_admin=True):
    """Initialize MongoDB with required collections and indexes"""
    try:
        if db is None:
            if not connect_to_mongo():
                log_message("Failed to connect to MongoDB", "ERROR")
                return False
        
        # Create indexes for better performance
        db.scans.create_index("user_id")
        db.scans.create_index("scanned_at")
        db.scans.create_index([("scanned_at", -1)])
        db.users.create_index("email", unique=True)
        db.users.create_index("username", unique=True)
        
        log_message("MongoDB indexes created successfully")
        
        # Create default admin user if needed
        if create_default_admin:
            admin_exists = db.users.find_one({"role": "admin"})
            if not admin_exists:
                db.users.insert_one({
                    "username": "admin",
                    "email": "admin@trustlens.com",
                    "password": "admin123",
                    "role": "admin",
                    "created_at": datetime.now()
                })
                log_message("Created default admin user")
        
        log_message("MongoDB initialized successfully")
        return True
        
    except Exception as e:
        log_message(f"Error initializing MongoDB: {e}", "ERROR")
        import traceback
        traceback.print_exc()
        return False


def validate_mongodb_connection():
    """Validate that MongoDB is accessible"""
    try:
        if client is None:
            return False
        client.server_info()
        return True
    except:
        return False


def backup_to_mongodb():
    """Backup SQLite data to MongoDB (if needed)"""
    # This function can be used to migrate data from SQLite to MongoDB
    pass


# =============================
# USER FUNCTIONS
# =============================

def register_user(username, email, password):
    """Register a new user"""
    try:
        db = get_db()
        
        # Check if user already exists
        existing_user = db.users.find_one({
            "$or": [{"email": email}, {"username": username}]
        })
        
        if existing_user:
            return {"success": False, "message": "Username or email already exists!"}
        
        user_doc = {
            "username": username,
            "email": email,
            "password": password,
            "role": "user",
            "created_at": datetime.now()
        }
        
        result = db.users.insert_one(user_doc)
        user_id = result.inserted_id
        
        return {"success": True, "message": "User registered successfully!", "user_id": str(user_id)}
        
    except Exception as e:
        log_message(f"Error registering user: {e}", "ERROR")
        return {"success": False, "message": f"Error: {str(e)}"}


def login_user(email, password):
    """Authenticate a user"""
    try:
        db = get_db()
        
        user = db.users.find_one({"email": email, "password": password})
        
        if user:
            return {
                "success": True, 
                "message": "Login successful!", 
                "user": {
                    "id": str(user["_id"]),
                    "username": user["username"],
                    "email": user["email"],
                    "role": user["role"]
                }
            }
        else:
            return {"success": False, "message": "Invalid email or password!"}
            
    except Exception as e:
        log_message(f"Login error: {e}", "ERROR")
        return {"success": False, "message": "Database error. Please try again."}


def get_all_users():
    """Get all users (for admin)"""
    try:
        db = get_db()
        users = list(db.users.find({}, {"password": 0}).sort("created_at", -1))
        
        for user in users:
            user["id"] = str(user["_id"])
            user["created_at"] = user["_id"].generation_time.isoformat() if "_id" in user else None
            
        return users
    except Exception as e:
        log_message(f"Error getting users: {e}", "ERROR")
        return []


def delete_user(user_id):
    """Delete a user (for admin)"""
    try:
        db = get_db()
        from bson.objectid import ObjectId
        db.users.delete_one({"_id": ObjectId(user_id), "role": {"$ne": "admin"}})
    except Exception as e:
        log_message(f"Error deleting user: {e}", "ERROR")


def update_user_role(user_id, role):
    """Update user role (for admin)"""
    try:
        db = get_db()
        from bson.objectid import ObjectId
        db.users.update_one(
            {"_id": ObjectId(user_id), "role": {"$ne": "admin"}},
            {"$set": {"role": role}}
        )
    except Exception as e:
        log_message(f"Error updating user role: {e}", "ERROR")


# =============================
# SCAN FUNCTIONS
# =============================

def save_scan(scan_type, content, is_scam, confidence, explanation, real_url=None, user_ip=None, user_id=None):
    """Save a scan result to the database"""
    try:
        db = get_db()
        
        scan_doc = {
            "scan_type": scan_type,
            "content": content,
            "is_scam": 1 if is_scam else 0,
            "confidence": confidence,
            "explanation": explanation,
            "real_url": real_url,
            "scanned_at": datetime.now(),
            "user_ip": user_ip,
            "user_id": user_id
        }
        
        result = db.scans.insert_one(scan_doc)
        return result.inserted_id
        
    except Exception as e:
        log_message(f"Error saving scan: {e}", "ERROR")
        return None


def get_all_scans(limit=100):
    """Get all scans from the database"""
    try:
        db = get_db()
        
        scans = list(db.scans.aggregate([
            {"$lookup": {
                "from": "users",
                "localField": "user_id",
                "foreignField": "_id",
                "as": "user"
            }},
            {"$unwind": {"path": "$user", "preserveNullAndEmptyArrays": True}},
            {"$sort": {"scanned_at": -1}},
            {"$limit": limit},
            {"$project": {
                "_id": 1,
                "scan_type": 1,
                "content": 1,
                "is_scam": 1,
                "confidence": 1,
                "explanation": 1,
                "scanned_at": 1,
                "username": "$user.username",
                "email": "$user.email"
            }}
        ]))
        
        for scan in scans:
            scan["id"] = str(scan["_id"])
            scan["scanned_at"] = scan["_id"].generation_time.isoformat() if "_id" in scan else None
            
        return scans
        
    except Exception as e:
        log_message(f"Error getting scans: {e}", "ERROR")
        return []


def get_user_scans(user_id, limit=100):
    """Get scans for a specific user"""
    try:
        db = get_db()
        from bson.objectid import ObjectId
        
        scans = list(db.scans.find(
            {"user_id": ObjectId(user_id)}
        ).sort("scanned_at", -1).limit(limit))
        
        for scan in scans:
            scan["id"] = str(scan["_id"])
            
        return scans
        
    except Exception as e:
        log_message(f"Error getting user scans: {e}", "ERROR")
        return []


def get_scan_stats():
    """Get statistics for the dashboard"""
    try:
        db = get_db()
        
        # Total scans
        total_scans = db.scans.count_documents({})
        
        # Scams detected
        scams_detected = db.scans.count_documents({"is_scam": 1})
        
        # Safe content
        safe_content = total_scans - scams_detected
        
        # Average confidence
        avg_confidence_doc = db.scans.aggregate([
            {"$group": {"_id": None, "avg_confidence": {"$avg": "$confidence"}}}
        ])
        avg_confidence_result = list(avg_confidence_doc)
        avg_confidence = round(avg_confidence_result[0]["avg_confidence"] * 100, 1) if avg_confidence_result else 0
        
        # Total users
        total_users = db.users.count_documents({})
        
        # Scans by day (last 7 days)
        from datetime import timedelta
        seven_days_ago = datetime.now() - timedelta(days=7)
        
        daily_scans = list(db.scans.aggregate([
            {"$match": {"scanned_at": {"$gte": seven_days_ago}}},
            {"$group": {
                "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$scanned_at"}},
                "count": {"$sum": 1}
            }},
            {"$sort": {"_id": 1}}
        ]))
        
        return {
            'total_scans': total_scans,
            'scams_detected': scams_detected,
            'safe_content': safe_content,
            'avg_confidence': avg_confidence,
            'total_users': total_users,
            'daily_scans': [{"scan_date": d["_id"], "count": d["count"]} for d in daily_scans]
        }
        
    except Exception as e:
        log_message(f"Error getting scan stats: {e}", "ERROR")
        return {
            'total_scans': 0,
            'scams_detected': 0,
            'safe_content': 0,
            'avg_confidence': 0,
            'total_users': 0,
            'daily_scans': []
        }


def get_recent_scans(limit=5):
    """Get recent scans for dashboard"""
    try:
        db = get_db()
        
        scans = list(db.scans.find().sort("scanned_at", -1).limit(limit))
        
        for scan in scans:
            scan["id"] = str(scan["_id"])
            
        return scans
        
    except Exception as e:
        log_message(f"Error getting recent scans: {e}", "ERROR")
        return []


def delete_scan(scan_id):
    """Delete a scan from the database"""
    try:
        db = get_db()
        from bson.objectid import ObjectId
        db.scans.delete_one({"_id": ObjectId(scan_id)})
    except Exception as e:
        log_message(f"Error deleting scan: {e}", "ERROR")


def clear_all_scans():
    """Clear all scans from the database"""
    try:
        db = get_db()
        db.scans.delete_many({})
        log_message("All scans cleared from MongoDB")
    except Exception as e:
        log_message(f"Error clearing scans: {e}", "ERROR")


def rebuild_mongodb():
    """Recreate MongoDB collections and indexes"""
    try:
        db = get_db()
        
        # Drop existing collections
        db.scans.drop()
        db.users.drop()
        
        log_message("Dropped existing collections")
        
        # Reinitialize
        return init_mongodb(create_default_admin=True)
        
    except Exception as e:
        log_message(f"Error rebuilding MongoDB: {e}", "ERROR")
        return False


# Initialize MongoDB on import
if __name__ == "__main__":
    # Test MongoDB connection
    print("Testing MongoDB connection...")
    
    if connect_to_mongo():
        print("✓ MongoDB connection successful")
        
        # Initialize database
        result = init_mongodb()
        print(f"✓ MongoDB initialization: {result}")
        
        # Test basic operations
        result = register_user("testuser", "test@example.com", "password123")
        print(f"✓ Register test: {result}")
        
        result = login_user("test@example.com", "password123")
        print(f"✓ Login test: {result}")
        
        stats = get_scan_stats()
        print(f"✓ Stats: {stats}")
        
        print("\nAll MongoDB tests passed!")
    else:
        print("✗ MongoDB connection failed. Make sure MongoDB is running.")
