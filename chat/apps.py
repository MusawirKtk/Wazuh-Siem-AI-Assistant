from django.apps import AppConfig
import threading
import time


class ChatConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'chat'

    def ready(self):
        """
        Called when Django starts.
        Launches two daemon background threads:
          1. alert_sync   — polls Wazuh every 30 s, saves new alerts to SQLite
          2. vector_index — every 5 min, adds any un-indexed alerts to ChromaDB
        Both threads only start in the main Django process (not in the reloader
        child) thanks to the RUN_MAIN environment variable check.
        """
        import os
        if os.environ.get('RUN_MAIN') == 'true':
            threading.Thread(target=self.start_alert_sync,    daemon=True).start()
            threading.Thread(target=self.start_vector_indexer, daemon=True).start()

    # ── Thread 1: Wazuh → SQLite ──────────────────────────────────────────────

    def start_alert_sync(self):
        """Poll Wazuh Indexer every 30 s; save new alerts to the database."""
        time.sleep(5)   # let Django finish starting up

        print("\n" + "=" * 60)
        print("Auto-Sync: Starting automatic alert synchronization...")
        print("=" * 60 + "\n")

        from .wazuh_api_service import get_wazuh_api_service
        from django.utils import timezone
        from datetime import timedelta

        while True:
            try:
                wazuh_api = get_wazuh_api_service()

                from_time = timezone.now() - timedelta(minutes=5)
                filters   = {'timestamp': f'>{from_time.strftime("%Y-%m-%dT%H:%M:%S")}'}

                result = wazuh_api.get_alerts(offset=0, limit=500, filters=filters)

                if result['success']:
                    alerts_data = result['data'].get('data', {}).get('affected_items', [])

                    if alerts_data:
                        imported = 0
                        for alert_data in alerts_data:
                            try:
                                alert = self.parse_alert(alert_data)
                                if alert:
                                    alert.save()
                                    imported += 1
                            except Exception:
                                pass   # IntegrityError = duplicate, skip silently

                        if imported > 0:
                            print(
                                f"Auto-Sync: Imported {imported} new alerts "
                                f"at {timezone.now().strftime('%H:%M:%S')}"
                            )

            except Exception as e:
                print(f"Auto-Sync Error: {e}")

            time.sleep(30)

    # ── Thread 2: SQLite → ChromaDB ───────────────────────────────────────────

    def start_vector_indexer(self):
        """
        Every 5 minutes check for alerts that are not yet in the vector store
        and add them.

        Strategy: keep track of the latest `imported_at` timestamp we have
        successfully indexed.  On each cycle, fetch all WazuhAlert rows whose
        `imported_at` is newer than that watermark and add them to Chroma.

        This covers:
          - Alerts imported by the alert_sync thread above
          - Alerts imported by `python manage.py import_wazuh_alerts`
          - Alerts inserted by `python manage.py generate_test_scenario`
          - Any other direct DB insertions
        """
        # Wait longer so the LangChain service (which loads the HuggingFace
        # model ~30–60 s on first run) has time to initialise before we start
        # calling it from this thread.
        time.sleep(90)

        print("\n" + "=" * 60)
        print("Vector Indexer: Starting automatic vector store sync...")
        print("=" * 60 + "\n")

        from .langchain_service import get_langchain_service
        from .models import WazuhAlert
        from langchain_core.documents import Document
        from django.utils import timezone

        CHECK_INTERVAL_SECONDS = 300   # run every 5 minutes
        BATCH_SIZE             = 50    # documents per Chroma add_documents call

        # Watermark: we start from "now minus 5 minutes" to catch any alerts
        # that were inserted during the ~90 s startup delay.
        last_indexed_at = timezone.now() - __import__('datetime').timedelta(minutes=5)

        while True:
            try:
                # Find alerts saved to DB after the last time we ran
                new_alerts = list(
                    WazuhAlert.objects
                    .filter(imported_at__gt=last_indexed_at)
                    .order_by('imported_at')
                )

                if new_alerts:
                    svc = get_langchain_service()
                    vs  = svc.get_vector_store()

                    if vs is None:
                        # Vector store not initialised yet — create it
                        from langchain_community.vectorstores import Chroma
                        svc._vector_store = Chroma(
                            collection_name="wazuh_alerts",
                            embedding_function=svc.embeddings,
                            persist_directory=str(svc.vector_store_path),
                        )
                        vs = svc._vector_store

                    # Build Document objects
                    docs = []
                    for alert in new_alerts:
                        text = (
                            f"Severity: {alert.severity}\n"
                            f"Rule: {alert.rule_description}\n"
                            f"Agent: {alert.agent_name}\n"
                            f"MITRE Tactics: "
                            f"{', '.join(alert.mitre_tactic) if alert.mitre_tactic else 'None'}\n"
                            f"MITRE Techniques: "
                            f"{', '.join(alert.mitre_technique) if alert.mitre_technique else 'None'}\n"
                            f"Log: {alert.full_log or 'No log data'}"
                        )
                        docs.append(Document(
                            page_content=text,
                            metadata={
                                "alert_id":         alert.alert_id,
                                "id":               alert.id,
                                "severity":         alert.severity,
                                "rule_id":          alert.rule_id,
                                "rule_description": alert.rule_description,
                                "agent_name":       alert.agent_name,
                                "timestamp":        alert.timestamp.isoformat(),
                            },
                        ))

                    # Add in batches to avoid memory spikes
                    for i in range(0, len(docs), BATCH_SIZE):
                        vs.add_documents(docs[i: i + BATCH_SIZE])

                    # Persist (no-op on newer Chroma versions but harmless)
                    try:
                        vs.persist()
                    except Exception:
                        pass

                    # Advance the watermark to the imported_at of the last alert
                    last_indexed_at = new_alerts[-1].imported_at

                    print(
                        f"Vector Indexer: Added {len(new_alerts)} alert(s) to "
                        f"vector store at {timezone.now().strftime('%H:%M:%S')}"
                    )

            except Exception as e:
                print(f"Vector Indexer Error: {e}")

            time.sleep(CHECK_INTERVAL_SECONDS)

    # ── Alert parser (shared by both threads) ─────────────────────────────────

    def parse_alert(self, data):
        """Parse a raw Wazuh alert dict into a WazuhAlert model instance."""
        from .models import WazuhAlert
        from datetime import datetime

        try:
            rule   = data.get('rule', {})
            agent  = data.get('agent', {})

            mitre = rule.get('mitre', {})
            if isinstance(mitre, list) and len(mitre) > 0:
                mitre = mitre[0]

            win_data   = data.get('data', {}).get('win', {})
            win_system = win_data.get('system', {}) if isinstance(win_data, dict) else {}

            timestamp_str = data.get('timestamp', '')
            if timestamp_str:
                timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            else:
                from django.utils import timezone
                timestamp = timezone.now()

            return WazuhAlert(
                alert_id=data.get('id', data.get('_id', '')),
                timestamp=timestamp,
                rule_id=rule.get('id', ''),
                rule_level=rule.get('level', 0),
                rule_description=rule.get('description', ''),
                rule_groups=rule.get('groups', []),
                mitre_id=mitre.get('id') if isinstance(mitre, dict) else None,
                mitre_tactic=mitre.get('tactic') if isinstance(mitre, dict) else None,
                mitre_technique=mitre.get('technique') if isinstance(mitre, dict) else None,
                agent_id=agent.get('id', '000'),
                agent_name=agent.get('name', 'unknown'),
                agent_ip=agent.get('ip'),
                pci_dss=rule.get('pci_dss'),
                gdpr=rule.get('gdpr'),
                hipaa=rule.get('hipaa'),
                nist_800_53=rule.get('nist_800_53'),
                full_log=data.get('full_log', ''),
                decoder_name=data.get('decoder', {}).get('name', ''),
                location=data.get('location', ''),
                win_event_id=win_system.get('eventID'),
                win_provider_name=win_system.get('providerName'),
                raw_data=data,
            )

        except Exception:
            return None
