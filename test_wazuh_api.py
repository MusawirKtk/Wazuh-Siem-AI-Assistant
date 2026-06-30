"""
Quick test script for Wazuh API connectivity
"""
import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'soc_assistant.settings')
django.setup()

from chat.wazuh_api_service import get_wazuh_api_service

def test_wazuh_api():
    print("=" * 60)
    print("WAZUH API CONNECTION TEST")
    print("=" * 60)
    
    # Get service
    try:
        wazuh_api = get_wazuh_api_service()
        print("[OK] Wazuh API service initialized")
        print(f"    Manager URL: {wazuh_api.base_url}")
        print(f"    Indexer URL: {wazuh_api.indexer_url}")
    except Exception as e:
        print(f"[ERROR] Failed to initialize service: {e}")
        return
    
    # Test Manager API connection
    print("\n[1/2] Testing Wazuh Manager API connection...")
    result = wazuh_api.test_connection()
    
    if result['success']:
        print("[OK] Connected to Wazuh Manager successfully!")
        api_data = result.get('data', {}).get('data', {})
        print(f"    API Version: {api_data.get('api_version', 'N/A')}")
        print(f"    Hostname: {api_data.get('hostname', 'N/A')}")
    else:
        print(f"[ERROR] Manager connection failed: {result.get('error')}")
        print("\nPlease check:")
        print("  1. Wazuh Manager is running")
        print("  2. API token is valid (not expired)")
        print("  3. WAZUH_API_URL is correct in .env")
        return
    
    # Test Indexer connection and fetch alerts
    print("\n[2/2] Testing Wazuh Indexer and fetching alerts...")
    alerts_result = wazuh_api.get_alerts(offset=0, limit=5)
    
    if alerts_result['success']:
        data = alerts_result['data'].get('data', {})
        alerts = data.get('affected_items', [])
        total = data.get('total_affected_items', 0)
        
        print(f"[OK] Connected to Wazuh Indexer successfully!")
        print(f"    Total alerts available: {total}")
        print(f"    Sample alerts fetched: {len(alerts)}")
        
        if alerts:
            print("\nSample Alert Details:")
            for i, alert in enumerate(alerts[:3], 1):
                rule = alert.get('rule', {})
                agent = alert.get('agent', {})
                timestamp = alert.get('timestamp', 'N/A')
                
                print(f"\n  Alert #{i}:")
                print(f"    ID: {alert.get('id', alert.get('_id', 'N/A'))}")
                print(f"    Timestamp: {timestamp}")
                print(f"    Rule: {rule.get('description', 'N/A')}")
                print(f"    Level: {rule.get('level', 'N/A')}")
                print(f"    Agent: {agent.get('name', 'N/A')}")
        else:
            print("\n[WARNING] No alerts found in indexer")
            print("This could mean:")
            print("  1. Wazuh hasn't generated any alerts yet")
            print("  2. Alerts index doesn't exist")
            print("  3. No agents are connected")
    else:
        error = alerts_result.get('error', 'Unknown error')
        print(f"[ERROR] Indexer connection failed: {error}")
        
        if '401' in str(error):
            print("\nAuthentication failed. Please check:")
            print("  1. WAZUH_INDEXER_USERNAME in .env (default: admin)")
            print("  2. WAZUH_INDEXER_PASSWORD in .env")
            print("\nTo find your indexer password:")
            print("  - Docker: Check docker-compose.yml or .env")
            print("  - Manual: Check /etc/wazuh-indexer/opensearch-security/internal_users.yml")
            print("  - Test: curl -k -u admin:PASSWORD https://localhost:9200")
        elif '404' in str(error):
            print("\nAlerts index not found. Please check:")
            print("  1. Wazuh is generating alerts")
            print("  2. Filebeat is sending alerts to indexer")
            print("  3. Index pattern is correct (wazuh-alerts-*)")
        else:
            print("\nPlease check:")
            print("  1. Wazuh Indexer is running")
            print("  2. WAZUH_INDEXER_URL is correct in .env")
            print("  3. Firewall allows connection to port 9200")
        return
    
    print("\n" + "=" * 60)
    print("ALL TESTS PASSED - API is working correctly!")
    print("=" * 60)
    print("\nNext steps:")
    print("1. Import alerts: python manage.py import_wazuh_alerts --clear")
    print("2. Index for search: python manage.py index_alerts_vectorstore --rebuild")
    print("3. Start server: python manage.py runserver")
    print("4. Optional - Real-time sync: python manage.py sync_wazuh_alerts")

if __name__ == '__main__':
    test_wazuh_api()
