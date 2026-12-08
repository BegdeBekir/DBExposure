"""Lab / test stub: data stores the lab has no container for. Elasticsearch 6.8 without security (9200), CouchDB 2.1
'admin party' (5984), ClickHouse with a password-less default user (8123), InfluxDB 1.8 without auth (8086), Cassandra
with AllowAllAuthenticator (9042), SQL Server 2012 PRELOGIN without encryption (1433) and its Browser (UDP 1434), an
Oracle 11.2.0.1 listener (1521) and PostgreSQL trust authentication (5432). Answers only what DBExposure asks."""
import json
import socket
import struct
import threading
from urllib.parse import parse_qs, urlparse


def http_handler(routes, server="", extra=None):
    """routes: {path: (status, body, headers)} or a callable(path, query) -> (status, body, headers)."""
    def h(c):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
        line = data.split(b"\r\n", 1)[0].decode()
        target = line.split()[1]
        u = urlparse(target)
        res = routes(u.path, parse_qs(u.query)) if callable(routes) else routes.get(u.path + ("?" + u.query if u.query else ""),
                                                                                        routes.get(u.path, (404, "not found", {})))
        status, body, hdrs = res
        if not isinstance(body, (str, bytes)):
            body = json.dumps(body)
            hdrs = dict(hdrs, **{"Content-Type": "application/json"})
        body = body.encode() if isinstance(body, str) else body
        head = "HTTP/1.1 %d X\r\nContent-Length: %d\r\nConnection: close\r\n" % (status, len(body))
        if server:
            head += "Server: %s\r\n" % server
        for k, v in hdrs.items():
            head += "%s: %s\r\n" % (k, v)
        c.sendall(head.encode() + b"\r\n" + body)
    return h


ES = {"/": (200, {"name": "es01", "cluster_name": "corp-logs", "version": {"number": "6.8.23", "build_flavor": "default"},
                  "tagline": "You Know, for Search"}, {}),
      "/_cat/indices": (200, [{"index": "customers", "docs.count": "120433", "store.size": "88123456"},
                              {"index": "app-logs-2026.12", "docs.count": "5400000", "store.size": "2100000000"},
                              {"index": ".kibana", "docs.count": "12", "store.size": "40000"}], {})}
ES_SECURED = {"/": (401, {"error": {"type": "security_exception", "reason": "missing authentication credentials"}},
                    {"WWW-Authenticate": 'Basic realm="security" charset="UTF-8"'})}
COUCH = {"/": (200, {"couchdb": "Welcome", "version": "2.1.0"}, {}),
         "/_session": (200, {"ok": True, "userCtx": {"name": None, "roles": ["_admin"]}}, {}),
         "/_all_dbs": (200, ["_replicator", "_users", "invoices", "hr"], {})}
COUCH_LOCKED = {"/": (200, {"couchdb": "Welcome", "version": "3.3.3"}, {}),
                "/_session": (200, {"ok": True, "userCtx": {"name": None, "roles": []}}, {}),
                "/_all_dbs": (401, {"error": "unauthorized"}, {})}


def clickhouse(password=False):
    def r(path, q):
        if path == "/" and "query" not in q:
            return 200, "Ok.\n", {}
        if password:
            return 516, "Code: 516. DB::Exception: default: Authentication failed", {"X-ClickHouse-Exception-Code": "516"}
        sql = q.get("query", [""])[0]
        if sql == "SELECT version()":
            return 200, "23.3.8.21\n", {}
        if sql == "SHOW DATABASES":
            return 200, "INFORMATION_SCHEMA\ndefault\nanalytics\nsystem\n", {}
        return 400, "", {}
    return r


def influx(version="1.8.10", auth=False, setup=True):
    def r(path, q):
        if path == "/ping":
            return 204, "", {"X-Influxdb-Version": version}
        if path == "/query":
            if auth:
                return 401, {"error": "unable to parse authentication credentials"}, {}
            return 200, {"results": [{"statement_id": 0, "series": [{"name": "databases", "columns": ["name"],
                                                                      "values": [["_internal"], ["telegraf"]]}]}]}, {}
        if path == "/api/v2/setup":
            return 200, {"allowed": setup}, {}
        return 404, "", {}
    return r


def cassandra(auth=False, max_version=4):
    def h(c):
        hdr = c.recv(9)
        ver, _, stream, op, ln = struct.unpack(">BBhBi", hdr)
        c.recv(ln) if ln else None
        if ver > max_version:
            msg = b"Invalid or unsupported protocol version"
            body = struct.pack(">iH", 0x000A, len(msg)) + msg
            c.sendall(struct.pack(">BBhBi", 0x80 | max_version, 0, stream, 0x00, len(body)) + body)
            return
        if auth:
            name = b"org.apache.cassandra.auth.PasswordAuthenticator"
            body, op = struct.pack(">H", len(name)) + name, 0x03
        else:
            body, op = b"", 0x02
        c.sendall(struct.pack(">BBhBi", 0x80 | ver, 0, stream, op, len(body)) + body)
    return h


def mssql(version=(11, 0, 2100), enc=2):
    def h(c):
        c.recv(4096)
        opts = [(0, bytes([version[0], version[1]]) + struct.pack(">HH", version[2], 0)), (1, bytes([enc])), (2, b"\x00"),
                (3, b""), (4, b"\x00")]
        off = len(opts) * 5 + 1
        head, data = b"", b""
        for tok, val in opts:
            head += struct.pack(">BHH", tok, off + len(data), len(val))
            data += val
        payload = head + b"\xff" + data
        c.sendall(struct.pack(">BBHHBB", 0x04, 1, 8 + len(payload), 0, 1, 0) + payload)
    return h


def mssql_browser(sock):
    while True:
        try:
            data, addr = sock.recvfrom(1024)
        except OSError:
            return
        if data[:1] in (b"\x02", b"\x03"):
            txt = b"ServerName;SQL01;InstanceName;MSSQLSERVER;IsClustered;No;Version;11.0.2100.60;tcp;1433;;" \
                  b"ServerName;SQL01;InstanceName;FINANCE;IsClustered;No;Version;11.0.2100.60;tcp;49712;;"
            sock.sendto(b"\x05" + struct.pack("<H", len(txt)) + txt, addr)


def oracle(vsnnum=186647040, banner=None):
    def h(c):
        c.recv(4096)
        if banner:  # pre-10g: the listener answers the command
            data = banner.encode()
            typ = 2
        else:
            data = ("(DESCRIPTION=(TMP=)(VSNNUM=%d)(ERR=1189)(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))" % vsnnum).encode()
            typ = 4
            data = struct.pack(">BBH", 1, 1, len(data)) + data
        c.sendall(struct.pack(">HHBBH", 8 + len(data), 0, typ, 0, 0) + data)
    return h


def postgres(method=0, ssl=False, version="9.6.24"):
    def h(c):
        hdr = c.recv(8)
        ln, code = struct.unpack(">ii", hdr)
        if code == 80877103:
            c.sendall(b"S" if ssl else b"N")
            return
        c.recv(ln - 8)
        if method == 0:
            msg = struct.pack(">ci", b"R", 8) + struct.pack(">i", 0)
            for k, v in (("server_version", version), ("server_encoding", "UTF8")):
                b = k.encode() + b"\x00" + v.encode() + b"\x00"
                msg += b"S" + struct.pack(">i", 4 + len(b)) + b
            msg += b"Z" + struct.pack(">i", 5) + b"I"
            c.sendall(msg)
            c.recv(16)
        elif method == -1:
            b = b"SFATAL\x00C28000\x00Mno pg_hba.conf entry for host \"10.77.0.100\", user \"postgres\"\x00\x00"
            c.sendall(b"E" + struct.pack(">i", 4 + len(b)) + b)
        else:
            body = struct.pack(">i", method) + (b"\x00\x00\x00\x00" if method == 5 else b"")
            if method == 10:
                body = struct.pack(">i", 10) + b"SCRAM-SHA-256\x00\x00"
            c.sendall(b"R" + struct.pack(">i", 4 + len(body)) + body)
    return h


def serve(port, handler, bind="0.0.0.0"):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.settimeout(5)

            def run(c=c):
                try:
                    handler(c)
                except (OSError, ValueError, struct.error):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


if __name__ == "__main__":
    serve(9200, http_handler(ES))
    serve(5984, http_handler(COUCH, server="CouchDB/2.1.0 (Erlang OTP/19)"))
    serve(8123, http_handler(clickhouse()))
    serve(8086, http_handler(influx()))
    serve(9042, cassandra())
    serve(1433, mssql())
    serve(1521, oracle())
    serve(5432, postgres())
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", 1434))
    threading.Thread(target=mssql_browser, args=(u,), daemon=True).start()
    threading.Event().wait()
