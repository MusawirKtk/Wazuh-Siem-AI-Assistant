"""
Management command to continuously sync Wazuh alerts from API
Usage: python manage.py sync_wazuh_alerts [--interval SECONDS]
"""
import time
from datetime import datetime, timedelta
from django.core.management.base import BaseCommand, CommandError
from chat.models import WazuhAlert
from chat.wazuh_api_service import get_wazuh_api_service


class Command(BaseCommand):
    help = 'Continuously sync Wazuh alerts from API in real-time'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--interval',
            type=int,
            default=30,
            help='Sync interval in seconds (default: 30)'
        )
        parser.add_argument(
            '--lookback',
            type=int,
            default=5,
            help='Minutes to look back for new alerts (default: 5)'
        )
        parser.add_argument(
            '--initial-sync',
            action='store_true',
            help='Perform initial full sync before starting continuous sync'
        )
    
    def handle(self, *args, **options):
        interval = options['interval']
        lookback_minutes = options['lookback']
        initial_sync = options['initial_sync']
        
        # Get Wazuh API service
        try:
            wazuh_api = get_wazuh_api_service()
        except Exception as e:
            raise CommandError(f'Failed to initialize Wazuh API service: {e}')
        
        # Test connection
        self.stdout.write('Testing Wazuh API connection...')
        connection_result = wazuh_api.test_connection()
        
        if not connection_result['success']:
            raise CommandError(
                f"Failed to connect to Wazuh API: {connection_result.get('error', 'Unknown error')}"
            )
        
        self.stdout.write(self.style.SUCCESS('Connected to Wazuh API successfully!'))
        
        # Initial sync if requested
        if initial_sync:
            self.stdout.write('Performing initial full sync...')
            self.perform_full_sync(wazuh_api)
        
        # Start continuous sync
        self.stdout.write(self.style.SUCCESS(
            f'Starting continuous sync (interval: {interval}s, lookback: {lookback_minutes}m)'
        ))
        self.stdout.write('Press Ctrl+C to stop.')
        
        try:
            while True:
                self.sync_recent_alerts(wazuh_api, lookback_minutes)
                time.sleep(interval)
        
        except KeyboardInterrupt:
            self.stdout.write(self.style.SUCCESS('\nSync stopped by user.'))
    
    def perform_full_sync(self, wazuh_api):
        """Perform a full sync of all alerts"""
        imported = 0
        skipped = 0
        
        try:
            for alert_data in wazuh_api.fetch_all_alerts(batch_size=500):
                try:
                    alert = self.parse_alert(alert_data)
                    
                    if alert:
                        try:
                            alert.save()
                            imported += 1
                        except Exception:
                            skipped += 1
                    
                    if (imported + skipped) % 100 == 0:
                        self.stdout.write(f'Progress: {imported} imported, {skipped} skipped')
                
                except Exception as e:
                    self.stderr.write(f'Error processing alert: {e}')
            
            self.stdout.write(self.style.SUCCESS(
                f'Initial sync complete: {imported} imported, {skipped} skipped'
            ))
        
        except Exception as e:
            self.stderr.write(f'Error during initial sync: {e}')
    
    def sync_recent_alerts(self, wazuh_api, lookback_minutes):
        """Sync alerts from the last N minutes"""
        try:
            # Calculate lookback timestamp
            from_time = datetime.utcnow() - timedelta(minutes=lookback_minutes)
            
            # Fetch recent alerts
            filters = {
                'timestamp': f'>{from_time.strftime("%Y-%m-%dT%H:%M:%S")}'
            }
            
            result = wazuh_api.get_alerts(offset=0, limit=500, filters=filters)
            
            if not result['success']:
                self.stderr.write(f'Failed to fetch alerts: {result.get("error")}')
                return
            
            alerts_data = result['data'].get('data', {}).get('affected_items', [])
            
            if not alerts_data:
                self.stdout.write(f'[{datetime.now().strftime("%H:%M:%S")}] No new alerts')
                return
            
            imported = 0
            skipped = 0
            
            for alert_data in alerts_data:
                try:
                    alert = self.parse_alert(alert_data)
                    
                    if alert:
                        try:
                            alert.save()
                            imported += 1
                        except Exception:
                            skipped += 1
                
                except Exception as e:
                    self.stderr.write(f'Error processing alert: {e}')
            
            if imported > 0:
                self.stdout.write(
                    f'[{datetime.now().strftime("%H:%M:%S")}] '
                    f'Synced {imported} new alerts (skipped {skipped} duplicates)'
                )
        
        except Exception as e:
            self.stderr.write(f'Error syncing recent alerts: {e}')
    
    def parse_alert(self, data):
        """Parse alert JSON data from Wazuh API into WazuhAlert model"""
        try:
            # Extract rule information
            rule = data.get('rule', {})
            agent = data.get('agent', {})
            
            # Handle MITRE data (can be dict or list)
            mitre = rule.get('mitre', {})
            if isinstance(mitre, list) and len(mitre) > 0:
                mitre = mitre[0]
            
            # Extract Windows event data if present
            win_data = data.get('data', {}).get('win', {})
            win_system = win_data.get('system', {}) if isinstance(win_data, dict) else {}
            
            # Parse timestamp
            timestamp_str = data.get('timestamp', '')
            if timestamp_str:
                timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            else:
                timestamp = datetime.utcnow()
            
            alert = WazuhAlert(
                alert_id=data.get('id', data.get('_id', '')),
                timestamp=timestamp,
                
                # Rule information
                rule_id=rule.get('id', ''),
                rule_level=rule.get('level', 0),
                rule_description=rule.get('description', ''),
                rule_groups=rule.get('groups', []),
                
                # MITRE ATT&CK
                mitre_id=mitre.get('id') if isinstance(mitre, dict) else None,
                mitre_tactic=mitre.get('tactic') if isinstance(mitre, dict) else None,
                mitre_technique=mitre.get('technique') if isinstance(mitre, dict) else None,
                
                # Agent information
                agent_id=agent.get('id', '000'),
                agent_name=agent.get('name', 'unknown'),
                agent_ip=agent.get('ip'),
                
                # Compliance
                pci_dss=rule.get('pci_dss'),
                gdpr=rule.get('gdpr'),
                hipaa=rule.get('hipaa'),
                nist_800_53=rule.get('nist_800_53'),
                
                # Event details
                full_log=data.get('full_log', ''),
                decoder_name=data.get('decoder', {}).get('name', ''),
                location=data.get('location', ''),
                
                # Windows-specific
                win_event_id=win_system.get('eventID'),
                win_provider_name=win_system.get('providerName'),
                
                # Raw data
                raw_data=data
            )
            
            return alert
        
        except Exception as e:
            self.stderr.write(f'Error parsing alert: {e}')
            return None
