from __future__ import annotations

import argparse
import json
import logging
import sys

from sentinelx.config import Settings
from sentinelx.indexer import WazuhIndexerClient
from sentinelx.ingestion import IngestionWorker
from sentinelx.storage import SentinelStore


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelx")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-db", help="Create the SentinelX database schema")
    commands.add_parser("check-indexer", help="Check the configured Wazuh Indexer endpoint")
    ingest = commands.add_parser("ingest", help="Poll Wazuh Indexer for genuine endpoint events")
    ingest.add_argument("--once", action="store_true", help="Run one poll and exit")
    return parser


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = _parser().parse_args()
    settings = Settings.from_environment()

    if args.command == "init-db":
        store = SentinelStore(settings.database_url)
        try:
            store.initialize()
        finally:
            store.close()
        print("SentinelX database schema is ready.")
        return 0

    if not settings.wazuh_configured:
        print(
            "Wazuh Indexer is not configured. Set its URL, read-only username/password, and index pattern in .env.",
            file=sys.stderr,
        )
        return 2

    if args.command == "check-indexer":
        try:
            with WazuhIndexerClient(settings) as client:
                info = client.check_connection()
            print(json.dumps({key: info.get(key) for key in ("cluster_name", "cluster_uuid", "version")}, indent=2))
            return 0
        except Exception:
            logging.getLogger(__name__).exception("Wazuh Indexer check failed")
            return 1

    store = SentinelStore(settings.database_url)
    worker = IngestionWorker(settings, store)
    try:
        if args.once:
            result = worker.poll_once()
            print(json.dumps(result.__dict__ if hasattr(result, "__dict__") else {
                "fetched_documents": result.fetched_documents,
                "normalized_events": result.normalized_events,
                "inserted_events": result.inserted_events,
                "detections_created": result.detections_created,
            }, indent=2))
            return 0
        worker.run_forever()
    except KeyboardInterrupt:
        print("SentinelX ingestion stopped.")
    except Exception:
        logging.getLogger(__name__).exception("SentinelX ingestion stopped unexpectedly")
        return 1
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())