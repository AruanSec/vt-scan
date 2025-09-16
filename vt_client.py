import re
import vt
import asyncio
import hashlib
from urllib.parse import urlparse
from config import Config

class VTClient:
    """VirusTotal API client wrapper"""
    
    def __init__(self):
        if not Config.VIRUSTOTAL_API_KEY:
            raise ValueError("VirusTotal API key is required")
        self.api_key = Config.VIRUSTOTAL_API_KEY
    
    def detect_ioc_type(self, ioc):
        """
        Detect the type of IoC (Indicator of Compromise)
        Returns: 'url', 'file_hash', 'domain', 'ip', or 'unknown'
        """
        ioc = ioc.strip()
        
        # URL detection
        if ioc.startswith(('http://', 'https://', 'ftp://')):
            return 'url'
        
        # Hash detection (MD5, SHA1, SHA256)
        if re.match(r'^[a-fA-F0-9]{32}$', ioc):  # MD5
            return 'file_hash'
        elif re.match(r'^[a-fA-F0-9]{40}$', ioc):  # SHA1
            return 'file_hash'
        elif re.match(r'^[a-fA-F0-9]{64}$', ioc):  # SHA256
            return 'file_hash'
        
        # IP address detection
        ip_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        if re.match(ip_pattern, ioc):
            return 'ip'
        
        # Domain detection (basic)
        domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
        if re.match(domain_pattern, ioc) and '.' in ioc:
            return 'domain'
        
        return 'unknown'
    
    async def scan_ioc(self, ioc):
        """
        Scan an IoC using VirusTotal API
        Returns: dict with scan results
        """
        ioc_type = self.detect_ioc_type(ioc)
        
        if ioc_type == 'unknown':
            return {
                'ioc': ioc,
                'ioc_type': ioc_type,
                'status': 'error',
                'verdict': 'unknown',
                'error': 'Unable to detect IoC type',
                'raw_response': None,
                'stats': None
            }
        
        try:
            async with vt.Client(self.api_key) as client:
                result = await self._perform_scan(client, ioc, ioc_type)
                return result
                
        except vt.APIError as e:
            return {
                'ioc': ioc,
                'ioc_type': ioc_type,
                'status': 'error',
                'verdict': 'error',
                'error': f'VirusTotal API Error: {str(e)}',
                'raw_response': None,
                'stats': None
            }
        except Exception as e:
            return {
                'ioc': ioc,
                'ioc_type': ioc_type,
                'status': 'error',
                'verdict': 'error',
                'error': f'Unexpected error: {str(e)}',
                'raw_response': None,
                'stats': None
            }
    
    async def _perform_scan(self, client, ioc, ioc_type):
        """Perform the actual scan based on IoC type"""
        try:
            if ioc_type == 'url':
                # For URLs, we need to get the URL ID first
                url_id = vt.url_id(ioc)
                obj = await client.get_object_async(f'/urls/{url_id}')
            elif ioc_type == 'file_hash':
                obj = await client.get_object_async(f'/files/{ioc}')
            elif ioc_type == 'domain':
                obj = await client.get_object_async(f'/domains/{ioc}')
            elif ioc_type == 'ip':
                obj = await client.get_object_async(f'/ip_addresses/{ioc}')
            else:
                raise ValueError(f'Unsupported IoC type: {ioc_type}')
            
            # Extract scan results
            stats = obj.last_analysis_stats if hasattr(obj, 'last_analysis_stats') else {}
            
            # Determine overall verdict
            verdict = self._determine_verdict(stats)
            
            # Extract additional info
            scan_id = getattr(obj, 'id', None)
            
            return {
                'ioc': ioc,
                'ioc_type': ioc_type,
                'scan_id': scan_id,
                'status': 'completed',
                'verdict': verdict,
                'stats': dict(stats) if stats else {},
                'raw_response': obj.to_dict(),
                'error': None
            }
            
        except vt.APIError as e:
            if e.code == 'NotFoundError':
                return {
                    'ioc': ioc,
                    'ioc_type': ioc_type,
                    'status': 'not_found',
                    'verdict': 'not_found',
                    'error': 'IoC not found in VirusTotal database',
                    'raw_response': None,
                    'stats': {}
                }
            else:
                raise  # Re-raise other API errors
    
    def _determine_verdict(self, stats):
        """Determine overall verdict based on scan statistics"""
        if not stats:
            return 'no_data'
        
        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        harmless = stats.get('harmless', 0)
        undetected = stats.get('undetected', 0)
        
        if malicious > 0:
            return 'malicious'
        elif suspicious > 0:
            return 'suspicious'
        elif harmless > 0:
            return 'harmless'
        elif undetected > 0:
            return 'undetected'
        else:
            return 'no_data'
    
    def scan_ioc_sync(self, ioc):
        """Synchronous wrapper for scan_ioc"""
        return asyncio.run(self.scan_ioc(ioc))
    
    async def batch_scan_iocs(self, iocs, max_concurrent=5):
        """Scan multiple IoCs concurrently"""
        semaphore = asyncio.Semaphore(max_concurrent)
        
        async def scan_with_semaphore(ioc):
            async with semaphore:
                return await self.scan_ioc(ioc)
        
        tasks = [scan_with_semaphore(ioc) for ioc in iocs]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Convert exceptions to error results
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                processed_results.append({
                    'ioc': iocs[i],
                    'ioc_type': 'unknown',
                    'status': 'error',
                    'verdict': 'error',
                    'error': str(result),
                    'raw_response': None,
                    'stats': None
                })
            else:
                processed_results.append(result)
        
        return processed_results
    
    def batch_scan_iocs_sync(self, iocs, max_concurrent=5):
        """Synchronous wrapper for batch_scan_iocs"""
        return asyncio.run(self.batch_scan_iocs(iocs, max_concurrent))
