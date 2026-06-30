"""
Management command to import Wazuh alerts from Wazuh API
Usage: python manage.py import_wazuh_alerts [--clear] [--max-alerts N]
"""
import time
from datetime import datetime
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from chat.models import WazuhAlert
from chat.wazuh_api_service import get_wazuh_api_service


class Command(BaseCommand):
    help = 'Import Wazuh alerts from Wazuh API into database'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--clear',
            action='store_true',
            help='Clear all existing alerts before importing'
        )
        parser.add_argument(
            '--max-alerts',
            type=int,
            default=None,
            help='Maximum number of alerts to import (default: all)'
        )
        parser.add_argument(
            '--batch-size',
            type=int,
            default=500,
            help='Number of alerts to fetch per API request (default: 500)'
        )
        parser.add_argument(
            '--hours',
            type=int,
            default=None,
            help='Only fetch alerts from the last N hours'
        )
        parser.add_argument(
            '--severity',
            type=int,
            default=None,
            help='Minimum severity level to import'
        )
    
    def handle(self, *args, **options):
        clear_existing = options['clear']
        max_alerts = options['max_alerts']
        batch_size = options['batch_size']
        hours = options['hours']
        severity = options['severity']
        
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
        
        # Clear existing alerts if requested
        if clear_existing:
            count = WazuhAlert.objects.count()
            WazuhAlert.objects.all().delete()
            self.stdout.write(self.style.WARNING(f'Deleted {count} existing alerts'))
        
        # Import alerts from API
        self.import_from_api(wazuh_api, batch_size, max_alerts, hours, severity)
    
    def import_from_api(self, wazuh_api, batch_size, max_alerts, hours, severity):
        """Import alerts from Wazuh API"""
        imported = 0
        skipped = 0
        errors = 0
        
        self.stdout.write('Fetching alerts from Wazuh API...')
        
        try:
            # Build filters
            filters = {}
            if hours:
                from datetime import timedelta
                from_date = datetime.utcnow() - timedelta(hours=hours)
                filters['timestamp'] = f'>{from_date.strftime("%Y-%m-%dT%H:%M:%S")}'
            
            if severity:
                filters['rule.level'] = f'>={severity}'
            
            # Fetch alerts with pagination
            alert_count = 0
            for alert_data in wazuh_api.fetch_all_alerts(batch_size=batch_size, max_alerts=max_alerts):
                try:
                    alert = self.parse_alert(alert_data)
                    
                    if alert:
                        try:
                            alert.save()
                            imported += 1
                        except Exception:
                            skipped += 1
                    
                    alert_count += 1
                    
                    # Progress update every 100 alerts
                    if alert_count % 100 == 0:
                        self.stdout.write(
                            f'Progress: {imported} imported, {skipped} skipped ({alert_count} processed)'
                        )
                
                except Exception as e:
                    errors += 1
                    self.stderr.write(f'Error processing alert: {e}')
            
            self.stdout.write(self.style.SUCCESS(
                f'\nImport complete!\n'
                f'  Imported: {imported}\n'
                f'  Skipped (duplicates): {skipped}\n'
                f'  Errors: {errors}'
            ))
        
        except Exception as e:
            raise CommandError(f'Failed to fetch alerts from API: {e}')
    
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

