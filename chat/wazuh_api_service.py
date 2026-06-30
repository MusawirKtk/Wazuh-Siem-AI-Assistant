"""
Wazuh API Service
Handles all interactions with Wazuh API for fetching security alerts

Note: Wazuh 4.x stores alerts in Elasticsearch/OpenSearch indices.
This service provides methods to query alerts through the Wazuh indexer API.
"""
import requests
from django.conf import settings
from datetime import datetime, timedelta
import urllib3
import json


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_SETTINGS_SENTINEL = object()


class WazuhAPIService:
    """
    Service for interacting with Wazuh Manager API and Wazuh Indexer.

    All credential and URL parameters can be supplied explicitly, making it
    safe to instantiate one service per organisation / per request without
    touching global Django settings.  When a parameter is omitted (or the
    sentinel default is kept), the value falls back to the corresponding
    Django setting — preserving full backward compatibility for single-tenant
    deployments.

    Parameters
    ----------
    manager_url : str
        Base URL of the Wazuh Manager REST API (e.g. ``https://wazuh.host:55000``).
    manager_username : str
        Wazuh Manager API username.
    manager_password : str
        Wazuh Manager API password.
    verify_ssl : bool
        Whether to verify TLS certificates on all outbound requests.
    indexer_url : str
        Base URL of the Wazuh Indexer / OpenSearch / Elasticsearch instance
        (e.g. ``https://wazuh.indexer:9200``).  Must be supplied independently
        — the old port-swap heuristic has been removed.
    indexer_username : str
        Wazuh Indexer username (default ``admin``).
    indexer_password : str
        Wazuh Indexer password.
    index_pattern : str
        Elasticsearch index pattern used when searching for alerts.
        Defaults to ``wazuh-alerts-*``; override for custom index names.
    """

    def __init__(
        self,
        manager_url=_SETTINGS_SENTINEL,
        manager_username=_SETTINGS_SENTINEL,
        manager_password=_SETTINGS_SENTINEL,
        verify_ssl=_SETTINGS_SENTINEL,
        indexer_url=_SETTINGS_SENTINEL,
        indexer_username=_SETTINGS_SENTINEL,
        indexer_password=_SETTINGS_SENTINEL,
        index_pattern="wazuh-alerts-*",
    ):
        # Manager credentials — fall back to Django settings when not supplied
        self.base_url = (
            manager_url if manager_url is not _SETTINGS_SENTINEL
            else settings.WAZUH_API_URL
        )
        self.username = (
            manager_username if manager_username is not _SETTINGS_SENTINEL
            else settings.WAZUH_API_USERNAME
        )
        self.password = (
            manager_password if manager_password is not _SETTINGS_SENTINEL
            else settings.WAZUH_API_PASSWORD
        )
        self.verify_ssl = (
            verify_ssl if verify_ssl is not _SETTINGS_SENTINEL
            else settings.WAZUH_API_VERIFY_SSL
        )

        self.token = None
        self.token_expiry = None

        # Authenticate and get token
        self._authenticate()

        # Indexer credentials — each must be supplied independently.
        # There is intentionally no port-swap fallback from the manager URL.
        self.indexer_url = (
            indexer_url if indexer_url is not _SETTINGS_SENTINEL
            else getattr(settings, 'WAZUH_INDEXER_URL', 'https://localhost:9200')
        )
        self.indexer_username = (
            indexer_username if indexer_username is not _SETTINGS_SENTINEL
            else getattr(settings, 'WAZUH_INDEXER_USERNAME', 'admin')
        )
        self.indexer_password = (
            indexer_password if indexer_password is not _SETTINGS_SENTINEL
            else getattr(settings, 'WAZUH_INDEXER_PASSWORD', '')
        )

        # Index pattern — configurable per organisation
        self.index_pattern = index_pattern

        # Indexer uses basic auth
        from requests.auth import HTTPBasicAuth
        self.indexer_auth = HTTPBasicAuth(self.indexer_username, self.indexer_password)
        self.indexer_headers = {
            "Content-Type": "application/json"
        }
    
    def _authenticate(self):
        """Authenticate with Wazuh API and get JWT token"""
        try:
            from requests.auth import HTTPBasicAuth
            response = requests.post(
                f"{self.base_url}/security/user/authenticate",
                auth=HTTPBasicAuth(self.username, self.password),
                verify=self.verify_ssl,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                self.token = data.get('data', {}).get('token')
                
                # Token typically expires in 15 minutes
                from datetime import datetime, timedelta
                self.token_expiry = datetime.utcnow() + timedelta(minutes=14)
                
                return True
            else:
                print(f"Authentication failed: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            print(f"Authentication error: {e}")
            return False
    
    def _ensure_authenticated(self):
        """Ensure we have a valid token, refresh if needed"""
        from datetime import datetime
        
        if not self.token or (self.token_expiry and datetime.utcnow() >= self.token_expiry):
            self._authenticate()
    
    def _get_headers(self):
        """Get headers with current token"""
        self._ensure_authenticated()
        return {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json"
        }
    
    def test_connection(self):
        """
        Test connection to Wazuh API
        
        Returns:
            dict: Connection status and info
        """
        try:
            response = requests.get(
                f"{self.base_url}/",
                headers=self._get_headers(),
                verify=self.verify_ssl,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'success': True,
                    'message': 'Connected to Wazuh API',
                    'data': data
                }
            else:
                return {
                    'success': False,
                    'message': f'API returned status {response.status_code}',
                    'error': response.text
                }
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'message': 'Failed to connect to Wazuh API',
                'error': str(e)
            }
    
    def get_alerts_from_indexer(self, offset=0, limit=500, query=None):
        """
        Fetch alerts from Wazuh Indexer (Elasticsearch/OpenSearch)
        
        Args:
            offset: Pagination offset
            limit: Number of alerts to fetch
            query: Elasticsearch query (default: match_all)
            
        Returns:
            dict: API response with alerts
        """
        if query is None:
            query = {"match_all": {}}
        
        search_body = {
            "from": offset,
            "size": min(limit, 10000),
            "query": query,
            "sort": [
                {"timestamp": {"order": "desc"}}
            ]
        }
        
        try:
            response = requests.post(
                f"{self.indexer_url}/{self.index_pattern}/_search",
                headers=self.indexer_headers,
                auth=self.indexer_auth,
                json=search_body,
                verify=self.verify_ssl,
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                hits = data.get('hits', {}).get('hits', [])
                
                # Transform to match expected format
                alerts = []
                for hit in hits:
                    alert = hit.get('_source', {})
                    alert['_id'] = hit.get('_id')
                    alerts.append(alert)
                
                return {
                    'success': True,
                    'data': {
                        'data': {
                            'affected_items': alerts,
                            'total_affected_items': data.get('hits', {}).get('total', {}).get('value', 0)
                        }
                    }
                }
            else:
                return {
                    'success': False,
                    'error': f'Indexer returned status {response.status_code}',
                    'details': response.text
                }
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'error': f'Request failed: {str(e)}'
            }
    
    def get_alerts(self, offset=0, limit=500, sort=None, filters=None):
        """
        Fetch alerts (wrapper that uses indexer)
        
        Args:
            offset: Pagination offset
            limit: Number of alerts to fetch
            sort: Sort field (ignored, uses timestamp desc)
            filters: Dictionary of filter parameters
            
        Returns:
            dict: API response with alerts
        """
        # Build Elasticsearch query from filters
        query = {"match_all": {}}
        
        if filters:
            must_clauses = []
            
            for key, value in filters.items():
                if isinstance(value, str) and value.startswith('>'):
                    # Range query
                    must_clauses.append({
                        "range": {
                            key: {"gte": value[1:]}
                        }
                    })
                elif isinstance(value, str) and value.startswith('<'):
                    must_clauses.append({
                        "range": {
                            key: {"lte": value[1:]}
                        }
                    })
                else:
                    must_clauses.append({
                        "term": {key: value}
                    })
            
            if must_clauses:
                query = {
                    "bool": {
                        "must": must_clauses
                    }
                }
        
        return self.get_alerts_from_indexer(offset, limit, query)
    
    def get_alert_by_id(self, alert_id):
        """
        Get specific alert by ID
        
        Args:
            alert_id: Alert ID to fetch
            
        Returns:
            dict: Alert data
        """
        try:
            response = requests.get(
                f"{self.base_url}/security/alerts/{alert_id}",
                headers=self.headers,
                verify=self.verify_ssl,
                timeout=10
            )
            
            if response.status_code == 200:
                return {
                    'success': True,
                    'data': response.json()
                }
            else:
                return {
                    'success': False,
                    'error': f'Alert not found or API error: {response.status_code}'
                }
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    def get_alerts_summary(self):
        """
        Get summary statistics of alerts
        
        Returns:
            dict: Alert statistics
        """
        try:
            response = requests.get(
                f"{self.base_url}/security/alerts/summary",
                headers=self.headers,
                verify=self.verify_ssl,
                timeout=10
            )
            
            if response.status_code == 200:
                return {
                    'success': True,
                    'data': response.json()
                }
            else:
                return {
                    'success': False,
                    'error': f'API error: {response.status_code}'
                }
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    def get_recent_alerts(self, hours=24, severity=None, agent=None):
        """
        Get recent alerts with optional filters
        
        Args:
            hours: Number of hours to look back
            severity: Filter by severity level
            agent: Filter by agent name
            
        Returns:
            list: List of alerts
        """
        # Calculate timestamp
        from_date = datetime.utcnow() - timedelta(hours=hours)
        timestamp_filter = from_date.strftime('%Y-%m-%dT%H:%M:%S')
        
        filters = {
            'timestamp': f'>{timestamp_filter}'
        }
        
        if severity:
            filters['rule.level'] = f'>={severity}'
        
        if agent:
            filters['agent.name'] = agent
        
        result = self.get_alerts(offset=0, limit=500, filters=filters)
        
        if result['success']:
            return result['data'].get('data', {}).get('affected_items', [])
        else:
            return []
    
    def fetch_all_alerts(self, batch_size=500, max_alerts=None):
        """
        Fetch all alerts with pagination
        
        Args:
            batch_size: Number of alerts per request
            max_alerts: Maximum number of alerts to fetch (None = all)
            
        Yields:
            dict: Alert data
        """
        offset = 0
        total_fetched = 0
        
        while True:
            result = self.get_alerts(offset=offset, limit=batch_size)
            
            if not result['success']:
                print(f"Error fetching alerts: {result.get('error')}")
                break
            
            data = result['data'].get('data', {})
            alerts = data.get('affected_items', [])
            
            if not alerts:
                break
            
            for alert in alerts:
                yield alert
                total_fetched += 1
                
                if max_alerts and total_fetched >= max_alerts:
                    return
            
            # Check if there are more alerts
            total_items = data.get('total_affected_items', 0)
            if offset + batch_size >= total_items:
                break
            
            offset += batch_size


# ──────────────────────────────────────────────────────────────────────────────
# Module-level helpers
# ──────────────────────────────────────────────────────────────────────────────

def create_wazuh_api_service(
    manager_url,
    manager_username,
    manager_password,
    indexer_url,
    indexer_username,
    indexer_password,
    verify_ssl=False,
    index_pattern="wazuh-alerts-*",
):
    """
    Factory function — create a fully-configured ``WazuhAPIService`` from
    explicit credentials.  Use this for per-organisation / per-request
    instances instead of the global singleton.

    All parameters are required (no settings fallback) so callers must
    supply complete configuration upfront.
    """
    return WazuhAPIService(
        manager_url=manager_url,
        manager_username=manager_username,
        manager_password=manager_password,
        verify_ssl=verify_ssl,
        indexer_url=indexer_url,
        indexer_username=indexer_username,
        indexer_password=indexer_password,
        index_pattern=index_pattern,
    )


# Singleton — convenience accessor for the single-tenant / dev setup.
# In a multi-tenant deployment prefer ``create_wazuh_api_service()`` or
# pass an instance constructed from the organisation's stored credentials.
_wazuh_api_service = None


def get_wazuh_api_service():
    """
    Return the module-level singleton ``WazuhAPIService``, creating it on
    first call using Django settings.  Suitable for single-tenant deployments
    and the background alert-sync thread in ``chat/apps.py``.
    """
    global _wazuh_api_service
    if _wazuh_api_service is None:
        _wazuh_api_service = WazuhAPIService()
    return _wazuh_api_service
