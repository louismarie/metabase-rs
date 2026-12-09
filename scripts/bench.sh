#!/usr/bin/env bash
set -euo pipefail

cargo build --release -p metabase_rs-cli
BIN="./target/release/metabase-rs"

echo "==> Benchmarking $BIN on parity fixtures (32 cases)"
START_NS=$(date +%s%N)
"$BIN" --version
CLI_END_NS=$(date +%s%N)
CLI_MS=$(( (CLI_END_NS - START_NS) / 1000000 ))
echo "CLI cold startup: ${CLI_MS} ms"

cargo run --release -p metabase_rs-parity -- bench

echo "==> Benchmarking live HTTP server startup, cached query latency & Peak RSS"
python3 - "$BIN" <<'PYEOF'
import json, os, sqlite3, subprocess, sys, tempfile, time, urllib.request

bin_path = sys.argv[1]
with tempfile.TemporaryDirectory() as tmp:
    db_path = os.path.join(tmp, "bench.sqlite")
    meta_path = os.path.join(tmp, "meta.sqlite")
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE orders (id INTEGER PRIMARY KEY, country TEXT, status TEXT, revenue REAL, created_at TEXT);
        INSERT INTO orders VALUES
            (1, 'FR', 'paid', 200.0, '2025-01-15'),
            (2, 'US', 'paid', 350.0, '2025-02-10'),
            (3, 'DE', 'paid', 120.0, '2025-02-20'),
            (4, 'US', 'refunded', 80.0, '2025-03-01');
    """)
    conn.close()

    # Pre-initialize metadata DB once, then measure warm-DB production server startup
    def start_server():
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [bin_path, "serve", "--db", db_path, "--meta-db", meta_path, "--host", "127.0.0.1", "--port", "0"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        banner = proc.stderr.readline()
        boot_ms = (time.perf_counter() - t0) * 1000.0
        port = int(banner.split("http://127.0.0.1:")[1].split()[0])
        return proc, port, boot_ms

    p1, port1, cold_init_ms = start_server()
    p1.terminate()
    p1.wait(timeout=5)

    proc, port, boot_ms = start_server()
    try:
        base = f"http://127.0.0.1:{port}"
        def post(path, payload, token=None):
            hdrs = {"Content-Type": "application/json"}
            if token:
                hdrs["X-Metabase-Session"] = token
            req = urllib.request.Request(
                base + path,
                data=json.dumps(payload).encode(),
                headers=hdrs,
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                return resp.read(), dict(resp.headers)

        body, _ = post("/api/session", {"username": "admin@metabase.local", "password": "metabase"})
        token = json.loads(body)["id"]

        query = {
            "database": 1,
            "type": "query",
            "query": {
                "source-table": "orders",
                "filter": ["=", ["field", "status"], "paid"],
                "breakout": [["field", "country"]],
                "aggregation": [["sum", ["field", "revenue"]]],
            },
        }
        # First call (cache MISS)
        t_miss0 = time.perf_counter()
        _, h_miss = post("/api/dataset", query, token)
        miss_ms = (time.perf_counter() - t_miss0) * 1000.0

        # 100 cached HTTP roundtrips over raw TCP socket (avoids urllib client overhead)
        import socket
        payload_bytes = json.dumps(query).encode()
        raw_req = (
            f"POST /api/dataset HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"X-Metabase-Session: {token}\r\n"
            f"Content-Length: {len(payload_bytes)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + payload_bytes
        iters = 100
        t_hit0 = time.perf_counter()
        last_resp = b""
        for _ in range(iters):
            s = socket.create_connection(("127.0.0.1", port))
            s.sendall(raw_req)
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
            s.close()
            last_resp = b"".join(chunks)
        avg_hit_ms = ((time.perf_counter() - t_hit0) * 1000.0) / iters
        assert b"X-Metabase-Cache: HIT" in last_resp, "expected cache HIT"

        # Verify XLSX export works
        xlsx_bytes, _ = post("/api/dataset/xlsx", query, token)
        assert xlsx_bytes[:4] == b"PK\x03\x04", "invalid XLSX magic"

        rss_mb = None
        status_path = f"/proc/{proc.pid}/status"
        if os.path.exists(status_path):
            with open(status_path) as f:
                for line in f:
                    if line.startswith("VmHWM:"):
                        rss_mb = float(line.split()[1]) / 1024.0
                        break

        print(f"Live server cold init (fresh catalog + PBKDF2 admin seed): {cold_init_ms:.2f} ms")
        print(f"Live server startup latency (existing catalog): {boot_ms:.2f} ms")
        print(f"Live HTTP /api/dataset cache MISS: {miss_ms:.2f} ms ({h_miss.get('X-Metabase-Cache')})")
        print(f"Live HTTP /api/dataset cache HIT avg ({iters}x over TCP): {avg_hit_ms:.3f} ms (HIT)")
        if rss_mb is not None:
            print(f"Live HTTP server Peak RSS (VmHWM): {rss_mb:.2f} MB")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
PYEOF

END_NS=$(date +%s%N)
ELAPSED_MS=$(( (END_NS - START_NS) / 1000000 ))
echo "Total harness bench elapsed: ${ELAPSED_MS} ms"
