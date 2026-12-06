"""Entrypoint for the MiniMail server."""

from __future__ import annotations

import logging
import os
import signal
import sys
from typing import Any

from mailserver.dns_client import DNSClient
from mailserver.server import MailServer
from mailserver.storage import MailStorage


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [mailserver] %(levelname)s %(message)s",
    )

    domain = os.environ.get("DOMAIN", "a.test")
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "2525"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    name_server = os.environ.get("NAME_SERVER", "").strip()
    name_server_port = int(os.environ.get("NAME_SERVER_PORT", "53"))
    relay_port = int(os.environ.get("RELAY_PORT", "2525"))

    storage = MailStorage(data_dir)
    dns_client = (
        DNSClient(nameserver_ip=name_server, port=name_server_port)
        if name_server
        else None
    )
    server = MailServer(
        domain=domain,
        storage=storage,
        dns_client=dns_client,
        host=host,
        port=port,
        relay_port=relay_port,
    )

    def _shutdown(_signum: int, _frame: Any) -> None:
        server.stop()

    signal.signal(signal.SIGTERM, _shutdown)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, _shutdown)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        storage.close()
        sys.exit(0)


if __name__ == "__main__":
    main()
