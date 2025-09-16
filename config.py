import os
from dotenv import load_dotenv

# Load environment variables from .env file if it exists
load_dotenv()

class Config:
    # VirusTotal API Key - REQUIRED
    VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY')
    
    # Flask settings
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')
    
    # Database settings
    DB_PATH = os.environ.get('DB_PATH', 'vt_scans.db')
    
    # File upload settings
    UPLOAD_FOLDER = os.environ.get('UPLOAD_FOLDER', 'uploads')
    MAX_CONTENT_LENGTH = int(os.environ.get('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))  # 16MB
    ALLOWED_EXTENSIONS = {'csv', 'txt'}
    
    # Scanning limits
    MAX_BATCH_SIZE = int(os.environ.get('MAX_BATCH_SIZE', 100))  # Limit to avoid API quota issues
    
    @staticmethod
    def validate_config():
        """Validate required configuration"""
        if not Config.VIRUSTOTAL_API_KEY:
            raise ValueError("VIRUSTOTAL_API_KEY environment variable is required")
        return True