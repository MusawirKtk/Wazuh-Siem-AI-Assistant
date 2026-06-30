"""
Management command to index Wazuh alerts into vector store for semantic search
Usage: python manage.py index_alerts_vectorstore
"""
from django.core.management.base import BaseCommand
from chat.langchain_service import get_langchain_service
from chat.models import WazuhAlert


class Command(BaseCommand):
    help = 'Index Wazuh alerts into vector store for semantic search'
    
    def add_arguments(self, parser):
        parser.add_argument(
            '--batch-size',
            type=int,
            default=100,
            help='Number of alerts to process in each batch (default: 100)'
        )
        parser.add_argument(
            '--rebuild',
            action='store_true',
            help='Rebuild vector store from scratch'
        )
    
    def handle(self, *args, **options):
        batch_size = options['batch_size']
        rebuild = options['rebuild']
        
        # Check if alerts exist
        total_alerts = WazuhAlert.objects.count()
        
        if total_alerts == 0:
            self.stdout.write(self.style.WARNING('No alerts found in database. Import alerts first.'))
            return
        
        self.stdout.write(f'Found {total_alerts} alerts to index')
        
        if rebuild:
            self.stdout.write(self.style.WARNING('Rebuilding vector store from scratch...'))
            # Delete existing vector store
            import shutil
            from pathlib import Path
            from django.conf import settings
            vector_store_path = Path(settings.BASE_DIR) / "vector_store"
            if vector_store_path.exists():
                shutil.rmtree(vector_store_path)
                self.stdout.write('Deleted existing vector store')
        
        try:
            # Get LangChain service
            self.stdout.write('Initializing LangChain service...')
            langchain_service = get_langchain_service()
            
            # Index alerts
            self.stdout.write(f'Indexing alerts (batch size: {batch_size})...')
            result = langchain_service.index_alerts_to_vector_store(batch_size=batch_size)
            
            self.stdout.write(self.style.SUCCESS(
                f'\nSuccessfully indexed {result["indexed"]} alerts into vector store!'
            ))
            self.stdout.write(f'  Total alerts: {result["total"]}')
            self.stdout.write(f'\nYou can now use semantic search in the chat interface!')
            self.stdout.write('Try asking: "Show me alerts related to privilege escalation"')
            
        except Exception as e:
            self.stdout.write(self.style.ERROR(f'Error indexing alerts: {str(e)}'))
            raise

