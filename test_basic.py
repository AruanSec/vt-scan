#!/usr/bin/env python3
"""
Basic test script for VirusTotal IoC Scanner
Tests IoC type detection functionality
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from vt_client import VTClient

def test_ioc_detection():
    """Test IoC type detection"""
    print("Testing IoC Type Detection...")
    
    # Create VT client without API key for testing detection only
    import config
    original_key = config.Config.VIRUSTOTAL_API_KEY
    config.Config.VIRUSTOTAL_API_KEY = "test_key"  # Temporary for testing
    
    try:
        client = VTClient()
        
        test_cases = [
            ("https://www.example.com", "url"),
            ("http://malicious-site.com", "url"),
            ("example.com", "domain"),
            ("malicious.net", "domain"),
            ("8.8.8.8", "ip"),
            ("192.168.1.1", "ip"),
            ("d41d8cd98f00b204e9800998ecf8427e", "file_hash"),  # MD5
            ("356a192b7913b04c54574d18c28d46e6395428ab", "file_hash"),  # SHA1
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "file_hash"),  # SHA256
            ("invalid-ioc-type", "unknown"),
        ]
        
        passed = 0
        total = len(test_cases)
        
        for ioc, expected in test_cases:
            detected = client.detect_ioc_type(ioc)
            status = "PASS" if detected == expected else "FAIL"
            print(f"  {ioc:<50} | Expected: {expected:<10} | Got: {detected:<10} | {status}")
            if detected == expected:
                passed += 1
        
        print(f"\nResults: {passed}/{total} tests passed")
        return passed == total
        
    finally:
        # Restore original key
        config.Config.VIRUSTOTAL_API_KEY = original_key

def test_database_init():
    """Test database initialization"""
    print("\nTesting Database Initialization...")
    
    try:
        from db import init_db, get_scan_statistics
        
        # Initialize database
        init_db()
        print("  Database initialized successfully")
        
        # Test basic query
        stats = get_scan_statistics()
        print(f"  Database query successful: {dict(stats)}")
        
        return True
        
    except Exception as e:
        print(f"  Database test failed: {e}")
        return False

def test_config():
    """Test configuration loading"""
    print("\nTesting Configuration...")
    
    try:
        from config import Config
        
        print(f"  Upload folder: {Config.UPLOAD_FOLDER}")
        print(f"  Max batch size: {Config.MAX_BATCH_SIZE}")
        print(f"  Allowed extensions: {Config.ALLOWED_EXTENSIONS}")
        print(f"  DB path: {Config.DB_PATH}")
        
        # Check if API key is configured (don't print it)
        has_api_key = bool(Config.VIRUSTOTAL_API_KEY)
        print(f"  API key configured: {has_api_key}")
        
        if not has_api_key:
            print("  WARNING: VirusTotal API key not configured!")
        
        return True
        
    except Exception as e:
        print(f"  Config test failed: {e}")
        return False

def main():
    """Run all tests"""
    print("=" * 60)
    print("VirusTotal IoC Scanner - Basic Tests")
    print("=" * 60)
    
    tests = [
        test_config,
        test_ioc_detection,
        test_database_init,
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"  Test failed with exception: {e}")
    
    print("\n" + "=" * 60)
    print(f"Overall Results: {passed}/{total} test suites passed")
    
    if passed == total:
        print("All tests passed! The application should work correctly.")
    else:
        print("Some tests failed. Please check the configuration.")
    
    return passed == total

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)