import sqlite3
import json
from datetime import datetime
from contextlib import contextmanager
from config import Config

def init_db():
    """Initialize the database with the scans table"""
    with sqlite3.connect(Config.DB_PATH) as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                scan_id TEXT,
                status TEXT,
                verdict TEXT,
                malicious_count INTEGER DEFAULT 0,
                suspicious_count INTEGER DEFAULT 0,
                harmless_count INTEGER DEFAULT 0,
                undetected_count INTEGER DEFAULT 0,
                date_scanned TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                raw_json TEXT,
                UNIQUE(ioc, ioc_type)
            )
        ''')
        
        # Create an index on date_scanned for faster queries
        conn.execute('CREATE INDEX IF NOT EXISTS idx_date_scanned ON scans(date_scanned)')
        conn.commit()

@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row  # Enable dict-like access to rows
    try:
        yield conn
    finally:
        conn.close()

def insert_scan_result(ioc, ioc_type, scan_id, status, verdict, raw_response=None, stats=None):
    """Insert or update a scan result in the database"""
    with get_db_connection() as conn:
        # Extract counts from stats if available
        malicious_count = 0
        suspicious_count = 0
        harmless_count = 0
        undetected_count = 0
        
        if stats:
            malicious_count = stats.get('malicious', 0)
            suspicious_count = stats.get('suspicious', 0)
            harmless_count = stats.get('harmless', 0)
            undetected_count = stats.get('undetected', 0)
        
        # Store raw response as JSON string
        raw_json = json.dumps(raw_response) if raw_response else None
        
        conn.execute('''
            INSERT OR REPLACE INTO scans 
            (ioc, ioc_type, scan_id, status, verdict, malicious_count, suspicious_count, 
             harmless_count, undetected_count, raw_json, date_scanned)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ''', (ioc, ioc_type, scan_id, status, verdict, malicious_count, 
              suspicious_count, harmless_count, undetected_count, raw_json))
        
        conn.commit()
        return conn.lastrowid

def fetch_recent_scans(limit=50):
    """Fetch recent scans from the database"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT id, ioc, ioc_type, status, verdict, malicious_count, 
                   suspicious_count, harmless_count, undetected_count, date_scanned
            FROM scans 
            ORDER BY date_scanned DESC 
            LIMIT ?
        ''', (limit,))
        return cursor.fetchall()

def fetch_scan_by_id(scan_id):
    """Fetch a specific scan by ID"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT * FROM scans WHERE id = ?
        ''', (scan_id,))
        return cursor.fetchone()

def search_scans(query):
    """Search scans by IoC content"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT id, ioc, ioc_type, status, verdict, malicious_count, 
                   suspicious_count, harmless_count, undetected_count, date_scanned
            FROM scans 
            WHERE ioc LIKE ? 
            ORDER BY date_scanned DESC 
            LIMIT 100
        ''', (f'%{query}%',))
        return cursor.fetchall()

def get_scan_statistics():
    """Get basic statistics about scans"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT 
                COUNT(*) as total_scans,
                COUNT(CASE WHEN verdict = 'malicious' THEN 1 END) as malicious_scans,
                COUNT(CASE WHEN verdict = 'suspicious' THEN 1 END) as suspicious_scans,
                COUNT(CASE WHEN verdict = 'harmless' THEN 1 END) as harmless_scans,
                COUNT(DISTINCT ioc_type) as unique_types
            FROM scans
        ''')
        return cursor.fetchone()

def check_existing_scan(ioc, ioc_type):
    """Check if an IoC has already been scanned recently"""
    with get_db_connection() as conn:
        cursor = conn.execute('''
            SELECT id, verdict, date_scanned FROM scans 
            WHERE ioc = ? AND ioc_type = ?
            ORDER BY date_scanned DESC LIMIT 1
        ''', (ioc, ioc_type))
        return cursor.fetchone()