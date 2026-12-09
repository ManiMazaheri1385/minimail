"""Phase 4 benchmark script: transfers a 1 MiB file and records results.csv."""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import tempfile
import threading
import time
from pathlib import Path

from client.__main__ import MiniMailClient
from mailserver.dns_client import DNSClient
from mailserver.server import MailServer
from mailserver.storage import MailStorage
from nameserver.__main__ import NameServer

ONE_MIB = 1_048_576


def append_result(csv_path: Path, file_bytes: int, duration_seconds: float, result: str) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not csv_path.exists() or csv_path.stat().st_size == 0
    with csv_path.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        if write_header:
            writer.writerow(["file_bytes", "duration_seconds", "result"])
        writer.writerow([file_bytes, round(duration_seconds, 4), result])


def run_transfer(
    host_a: str,
    port_a: int,
    host_b: str,
    port_b: int,
    recipient_domain: str,
    csv_path: Path,
    payload_bytes: int = ONE_MIB,
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        test_file = tmp_path / "payload_1mib.bin"
        raw = os.urandom(payload_bytes)
        test_file.write_bytes(raw)
        expected_sha = hashlib.sha256(raw).hexdigest()

        ca = MiniMailClient(host_a, port_a, timeout=60.0)
        cb = MiniMailClient(host_b, port_b, timeout=60.0)
        try:
            ca.connect()
            ca.register("bench_sender", "bench-pass")
            login_a = ca.login("bench_sender", "bench-pass")
            if login_a.get("code") != 200:
                raise RuntimeError(f"Sender login failed: {login_a}")

            cb.connect()
            cb.register("bench_recv", "bench-pass")
            login_b = cb.login("bench_recv", "bench-pass")
            if login_b.get("code") != 200:
                raise RuntimeError(f"Recipient login failed: {login_b}")

            start = time.perf_counter()
            send_resp = ca.send_email(
                to=f"bench_recv@{recipient_domain}",
                subject="Phase 4 1 MiB benchmark",
                body="Automated benchmark transfer",
                attachments=[test_file],
            )
            elapsed = time.perf_counter() - start

            if send_resp.get("code") != 200:
                append_result(csv_path, payload_bytes, elapsed, "failed")
                print(f"Transfer failed: {send_resp} ({elapsed:.4f}s)")
                return

            msg_id = send_resp["msg_id"]
            fetch_resp, saved = cb.fetch_email(msg_id, out_dir=tmp_path / "downloads")
            if fetch_resp.get("code") != 200 or not saved:
                append_result(csv_path, payload_bytes, elapsed, "failed")
                print(f"Fetch verification failed: {fetch_resp}")
                return

            downloaded = saved[0]
            actual_size = downloaded.stat().st_size
            actual_sha = hashlib.sha256(downloaded.read_bytes()).hexdigest()
            if actual_size != payload_bytes or actual_sha != expected_sha:
                append_result(csv_path, payload_bytes, elapsed, "failed")
                print(f"Integrity mismatch: size={actual_size} sha={actual_sha}")
                return

            append_result(csv_path, payload_bytes, elapsed, "success")
            print(
                f"Transfer OK: size={actual_size} bytes, duration={elapsed:.4f}s, "
                f"sha256={actual_sha}"
            )
        except Exception as exc:
            append_result(csv_path, payload_bytes, 0.0, "failed")
            print(f"Benchmark error: {exc}")
        finally:
            ca.close()
            cb.close()


def run_local_self_test(csv_path: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        zone_file = base / "zones.txt"
        zone_file.write_text(
            "a.test MX 30 10 mail.a.test\n"
            "mail.a.test A 30 127.0.0.1\n"
            "b.test MX 30 10 mail.b.test\n"
            "mail.b.test A 30 127.0.0.1\n",
            encoding="utf-8",
        )
        ns = NameServer(zone_file, host="127.0.0.1", port=0)
        ns_t = threading.Thread(target=ns.serve_forever, daemon=True)
        ns_t.start()

        sa = MailStorage(base / "a")
        sb = MailStorage(base / "b")
        sb_srv = MailServer("b.test", sb, DNSClient("127.0.0.1", ns.port), host="127.0.0.1", port=0)
        sb_t = threading.Thread(target=sb_srv.serve_forever, daemon=True)
        sb_t.start()

        sa_srv = MailServer(
            "a.test",
            sa,
            DNSClient("127.0.0.1", ns.port),
            host="127.0.0.1",
            port=0,
            relay_port=sb_srv.port,
        )
        sa_t = threading.Thread(target=sa_srv.serve_forever, daemon=True)
        sa_t.start()

        try:
            run_transfer("127.0.0.1", sa_srv.port, "127.0.0.1", sb_srv.port, "b.test", csv_path)
        finally:
            sa_srv.stop()
            sb_srv.stop()
            ns.stop()
            sa_t.join(timeout=2.0)
            sb_t.join(timeout=2.0)
            ns_t.join(timeout=2.0)
            sa.close()
            sb.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="MiniMail Phase 4 1 MiB Transfer Benchmark")
    parser.add_argument("--mode", choices=["docker", "local"], default="docker")
    parser.add_argument("--host-a", default="127.0.0.1")
    parser.add_argument("--port-a", type=int, default=25251)
    parser.add_argument("--host-b", default="127.0.0.1")
    parser.add_argument("--port-b", type=int, default=25252)
    parser.add_argument("--domain-b", default="b.test")
    parser.add_argument("--csv", default="results/results.csv")
    args = parser.parse_args()

    csv_path = Path(args.csv)
    if args.mode == "local":
        run_local_self_test(csv_path)
    else:
        run_transfer(args.host_a, args.port_a, args.host_b, args.port_b, args.domain_b, csv_path)


if __name__ == "__main__":
    main()
