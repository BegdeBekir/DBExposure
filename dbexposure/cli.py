"""DBExposure — databases and data stores reachable from the network: which answer without authentication (Redis,
MongoDB, Memcached, Elasticsearch / OpenSearch, CouchDB, Cassandra, ClickHouse, InfluxDB, PostgreSQL trust), which
send credentials or data unencrypted (PostgreSQL / MySQL without TLS, SQL Server without encryption), what the
SQL Server Browser and Oracle listener reveal, and which versions are end-of-life or carry known CVEs. Metadata
queries only (INFO, buildInfo / listDatabases, stats, /_cat/indices, SELECT version()): no data is read or written and
no password is tried."""
from __future__ import annotations

import functools
import http.client
import json
import os
import re
import socket
import ssl
import struct

from . import __version__
from . import _core as core
from . import _eol as eol

CONNECT_TIMEOUT = [2.0]
PORTS = {6379: "redis", 6380: "redis", 26379: "redis", 27017: "mongodb", 27018: "mongodb", 11211: "memcached", 5432: "postgresql", 3306: "mysql",
         1433: "mssql", 1521: "oracle", 9042: "cassandra", 9200: "elasticsearch", 5984: "couchdb", 8123: "clickhouse",
         8086: "influxdb", 7474: "neo4j", 7473: "neo4j"}
SERVICES = {"redis": "redis", "mongodb": "mongodb", "memcache": "memcached", "memcached": "memcached", "postgresql": "postgresql",
            "postgres": "postgresql", "mysql": "mysql", "ms-sql-s": "mssql", "mssql": "mssql", "oracle": "oracle",
            "oracle-tns": "oracle", "cassandra": "cassandra", "elasticsearch": "elasticsearch", "couchdb": "couchdb",
            "clickhouse": "clickhouse", "influxdb": "influxdb", "neo4j": "neo4j", "redis-sentinel": "redis"}


def connect(host: str, port: int, timeout: float, tls: bool = False) -> socket.socket:
    s = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
    s.settimeout(timeout)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            s = ctx.wrap_socket(s, server_hostname=host if not core_is_ip(host) else None)
        except (OSError, ssl.SSLError):
            s.close()
            raise
    return s


def plain_then_tls(fn, host, port, args, tls_first=False):
    """Runs an audit over plain TCP, then over TLS when the plain attempt did not identify the service
    (redis tls-port, mongod net.tls.mode requireTLS)."""
    for tls in ((True, False) if tls_first else (False, True)):
        try:
            res = fn(host, port, args, tls)
        except ssl.SSLError:
            res = None
        if res:
            for row in res[0]:
                row["tls"] = "yes" if tls else row.get("tls") or "no"
            return res
    return None


def recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


class Result:
    def __init__(self, host, port, engine):
        self.row = {"host": host, "port": port, "engine": engine, "version": "", "auth": "", "tls": "", "detail": ""}
        self.findings: list[core.Finding] = []
        self.host, self.port = host, port

    def add(self, check, sev, title, detail, ev, fix):
        self.findings.append(core.Finding(self.host, self.port, check, title, sev, detail, ev, fix))

    def versions(self, product: str, version: str, prefix: str, fix: str, banner: str = ""):
        a = eol.assess(product, version, banner=banner)
        if not a:
            return
        for v in a.vulns:
            sev = v.severity if not v.note else {"critical": "high", "high": "medium", "medium": "low"}.get(v.severity, v.severity)
            self.add(prefix + "-" + v.cve.lower(), sev, "%s %s: %s (%s)" % (product, version, v.title, v.cve), "%s:%d runs %s %s.%s%s" % (
                self.host, self.port, product, version,
                " Condition (not verified remotely, severity lowered one level): " + v.note + "." if v.note else "",
                " Distributions backport fixes: check the package version." if a.backport_possible else ""),
                {"cve": v.cve, "version": version}, fix)
        if a.status == "end-of-life":
            self.add(prefix + "-eol", "medium", "End-of-life %s %s" % (product, version), a.reason + ".", {"version": version}, fix)

    def out(self):
        return [self.row], self.findings


# -- Redis -----------------------------------------------------------------------
def resp_read(f) -> object:
    line = f.readline()
    if not line:
        raise ConnectionError("closed")
    t, rest = line[:1], line[1:].rstrip(b"\r\n")
    if t in (b"+", b"-"):
        return (t == b"-", rest.decode("utf-8", "replace"))
    if t == b":":
        return int(rest)
    if t == b"$":
        n = int(rest)
        return None if n < 0 else f.read(n + 2)[:-2].decode("utf-8", "replace")
    if t == b"*":
        n = int(rest)
        return None if n < 0 else [resp_read(f) for _ in range(n)]
    return (True, line.decode("latin-1", "replace").strip())


def resp_cmd(*parts: str) -> bytes:
    return b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p.encode()), p.encode()) for p in parts)


def info_dict(text: str) -> dict:
    return dict(l.split(":", 1) for l in text.splitlines() if ":" in l and not l.startswith("#"))


def audit_redis(host, port, args):
    return plain_then_tls(_redis, host, port, args, tls_first=port == 6380)


def _redis(host, port, args, tls):
    try:
        s = connect(host, port, args.timeout, tls)
    except OSError:
        return None
    r = Result(host, port, "Redis")
    try:
        f = s.makefile("rb")
        s.sendall(resp_cmd("INFO"))
        rep = resp_read(f)
        if isinstance(rep, tuple):
            err = rep[1]
            if "NOAUTH" in err or "Authentication required" in err:
                r.row["auth"] = "required"
            elif "DENIED" in err or "protected mode" in err:
                r.row["auth"], r.row["detail"] = "protected mode", "only local clients accepted"
            else:
                return None
            return r.out()
        if not isinstance(rep, str) or "redis_version" not in rep:
            return None
        info = info_dict(rep)
        ver = info.get("redis_version", "")
        r.row.update(version=ver, auth="none")
        if info.get("redis_mode") == "sentinel":
            return sentinel(r, s, f, info, ver)
        keys = sum(int(m) for m in re.findall(r"^db\d+:keys=(\d+)", rep, re.M))
        s.sendall(resp_cmd("CONFIG", "GET", "dir"))
        cfg = resp_read(f)
        cfg_ok = isinstance(cfg, list) and len(cfg) == 2
        role = info.get("role", "")
        r.row["detail"] = ", ".join(x for x in ("%d keys" % keys, "role " + role if role else "",
                                                ("os " + info["os"]) if info.get("os") else "",
                                                ("CONFIG dir " + cfg[1]) if cfg_ok else "CONFIG blocked") if x)
        r.add("redis-no-auth", "critical", "Redis without authentication", "%s:%d answers INFO without a password (Redis %s, %d keys%s). "
              "Anyone on the network can read and change every key%s." % (
                  host, port, ver, keys, ", " + info["os"] if info.get("os") else "",
                  ", and with CONFIG available (dir %s) write files on the server (SSH keys, cron, web shells) or load a module: "
                  "remote code execution as the redis user" % cfg[1] if cfg_ok else "; CONFIG is renamed or blocked"),
              {"version": ver, "keys": keys, "role": role, "os": info.get("os"), "config_dir": cfg[1] if cfg_ok else None,
               "connected_clients": info.get("connected_clients")},
              "requirepass / ACL users (Redis 6+), bind to localhost or the application network, protected-mode yes, "
              "rename-command CONFIG \"\".")
        r.versions("Redis", ver, "redis", "Update Redis to a supported release.")
    except (OSError, ValueError, ConnectionError):
        if not r.row["auth"]:
            return None
    finally:
        s.close()
    return r.out()


def sentinel(r, s, f, info, ver):
    r.row["engine"] = "Redis Sentinel"
    s.sendall(resp_cmd("SENTINEL", "MASTERS"))
    rep = resp_read(f)
    masters = []
    if isinstance(rep, list):
        for m in rep:
            if isinstance(m, list):
                d = dict(zip(m[0::2], m[1::2]))
                masters.append("%s %s:%s" % (d.get("name", "?"), d.get("ip", "?"), d.get("port", "?")))
    r.row["detail"] = "masters: " + ", ".join(masters) if masters else "no master"
    r.add("redis-sentinel-no-auth", "high", "Redis Sentinel without authentication",
          "%s:%d is a Redis Sentinel (%s) that answers without a password and names the monitored masters (%s). Anyone on the "
          "network can reconfigure it (SENTINEL SET / REMOVE / FAILOVER) and move the master role — or point clients at a "
          "server of their own." % (r.host, r.port, ver, ", ".join(masters) or "none"),
          {"version": ver, "masters": masters}, "Set requirepass / sentinel auth-pass and ACLs on Sentinel (Redis 6.2+), and restrict "
          "port 26379 to the Redis and application hosts.")
    return r.out()


# -- MongoDB ---------------------------------------------------------------------
def bson_encode(doc: dict) -> bytes:
    out = b""
    for k, v in doc.items():
        key = k.encode() + b"\x00"
        if isinstance(v, bool):
            out += b"\x08" + key + (b"\x01" if v else b"\x00")
        elif isinstance(v, int):
            out += b"\x10" + key + struct.pack("<i", v)
        elif isinstance(v, str):
            b = v.encode() + b"\x00"
            out += b"\x02" + key + struct.pack("<i", len(b)) + b
        elif isinstance(v, dict):
            out += b"\x03" + key + bson_encode(v)
        elif isinstance(v, list):
            out += b"\x04" + key + bson_encode({str(i): x for i, x in enumerate(v)})
    return struct.pack("<i", len(out) + 5) + out + b"\x00"


def bson_decode(data: bytes, i: int = 0, array: bool = False):
    n = struct.unpack("<i", data[i:i + 4])[0]
    end, i = i + n - 1, i + 4
    out: dict = {}
    while i < end:
        t = data[i]
        k_end = data.index(b"\x00", i + 1)
        key = data[i + 1:k_end].decode("utf-8", "replace")
        i = k_end + 1
        if t == 0x01:
            v, i = struct.unpack("<d", data[i:i + 8])[0], i + 8
        elif t in (0x02, 0x0D, 0x0E):
            ln = struct.unpack("<i", data[i:i + 4])[0]
            v, i = data[i + 4:i + 3 + ln].decode("utf-8", "replace"), i + 4 + ln
        elif t in (0x03, 0x04):
            ln = struct.unpack("<i", data[i:i + 4])[0]
            v, i = bson_decode(data, i, t == 0x04), i + ln
        elif t == 0x05:
            ln = struct.unpack("<i", data[i:i + 4])[0]
            v, i = data[i + 5:i + 5 + ln].hex(), i + 5 + ln
        elif t == 0x07:
            v, i = data[i:i + 12].hex(), i + 12
        elif t == 0x08:
            v, i = bool(data[i]), i + 1
        elif t in (0x09, 0x11, 0x12):
            v, i = struct.unpack("<q", data[i:i + 8])[0], i + 8
        elif t == 0x10:
            v, i = struct.unpack("<i", data[i:i + 4])[0], i + 4
        elif t in (0x0A, 0xFF, 0x7F):
            v = None
        elif t == 0x13:
            v, i = data[i:i + 16].hex(), i + 16
        else:
            break
        out[key] = v
    return [out[k] for k in sorted(out, key=lambda x: int(x) if x.isdigit() else 0)] if array else out


class Mongo:
    def __init__(self, s):
        self.s, self.rid = s, 0

    def _send(self, op: int, body: bytes):
        self.rid += 1
        self.s.sendall(struct.pack("<iiii", 16 + len(body), self.rid, 0, op) + body)
        hdr = recv_exact(self.s, 16)
        ln, _, _, rop = struct.unpack("<iiii", hdr)
        return rop, recv_exact(self.s, ln - 16)

    def query(self, cmd: dict) -> dict:
        rop, body = self._send(2004, struct.pack("<i", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + bson_encode(cmd))
        if rop == 1 and len(body) >= 20:
            return bson_decode(body, 20)
        if rop == 2013:
            return bson_decode(body, 5)
        return {}

    def msg(self, cmd: dict) -> dict:
        cmd = dict(cmd, **{"$db": "admin"})
        rop, body = self._send(2013, struct.pack("<I", 0) + b"\x00" + bson_encode(cmd))
        return bson_decode(body, 5) if rop == 2013 else {}


def audit_mongodb(host, port, args):
    return plain_then_tls(_mongodb, host, port, args)


def _mongodb(host, port, args, tls):
    try:
        s = connect(host, port, args.timeout, tls)
    except OSError:
        return None
    r = Result(host, port, "MongoDB")
    try:
        m = Mongo(s)
        hello = m.query({"isMaster": 1, "compression": ["zlib", "snappy", "zstd"]})
        if not hello or "maxWireVersion" not in hello:
            return None
        call = m.msg if hello.get("maxWireVersion", 0) >= 6 else m.query
        bi = call({"buildInfo": 1})
        ver = bi.get("version", "") if isinstance(bi, dict) else ""
        r.row["version"] = ver
        ld = call({"listDatabases": 1, "nameOnly": False})
        dbs = ld.get("databases") if isinstance(ld, dict) and ld.get("ok") in (1, 1.0, True) else None
        r.row["detail"] = ", ".join(x for x in (("replica set " + hello["setName"]) if hello.get("setName") else "",
                                                ("compression " + "/".join(hello["compression"])) if hello.get("compression") else "") if x)
        if dbs is not None:
            names = [d.get("name") for d in dbs if isinstance(d, dict)]
            user = [n for n in names if n not in ("admin", "local", "config")]
            size = sum(int(d.get("sizeOnDisk") or 0) for d in dbs if isinstance(d, dict))
            r.row["auth"] = "none"
            r.row["detail"] = ", ".join(x for x in ("%d databases (%s)" % (len(names), ", ".join(names[:5])), r.row["detail"]) if x)
            r.add("mongodb-no-auth", "critical", "MongoDB without authentication", "%s:%d lists its databases without credentials "
                  "(MongoDB %s): %s, %.1f MB on disk. Anyone on the network can read, change or drop every collection." % (
                      host, port, ver, ", ".join(names[:12]) or "-", size / 1e6),
                  {"version": ver, "databases": names[:100], "user_databases": user[:100], "size_on_disk": size},
                  "Enable authorization (security.authorization: enabled), create users, bind to the application network.")
        else:
            r.row["auth"] = "required" if ld.get("code") in (13, 18) or "auth" in str(ld.get("errmsg", "")).lower() else "?"
        comp = hello.get("compression") or []
        r.versions("MongoDB", ver, "mongodb", "Update MongoDB to a supported release.")
        for f in list(r.findings):
            if f.check == "mongodb-cve-2025-14847":
                if "zlib" in comp:  # condition verified: the server agreed to zlib in the handshake
                    f.severity = "high"
                    f.detail = f.detail.split(" Condition")[0] + " zlib compression is enabled (offered in the handshake)."
                elif "compression" in hello:
                    r.findings.remove(f)
    except (OSError, ValueError, ConnectionError, struct.error, IndexError):
        if not r.row["version"] and not r.row["auth"]:
            return None
    finally:
        s.close()
    return r.out()


# -- Memcached -------------------------------------------------------------------
def audit_memcached(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    data = b""
    try:
        s.sendall(b"stats\r\n")
        while not data.endswith((b"END\r\n", b"ERROR\r\n")) and len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    finally:
        s.close()
    stats = dict(re.findall(rb"STAT (\S+) (\S+)", data))
    if b"version" not in stats:
        return None
    st = {k.decode(): v.decode() for k, v in stats.items()}
    r = Result(host, port, "Memcached")
    items = int(st.get("curr_items", 0))
    r.row.update(version=st["version"], auth="none", detail="%d items, %s MB" % (items, round(int(st.get("bytes", 0)) / 1e6, 1)))
    r.add("memcached-no-auth", "high" if items else "medium", "Memcached without authentication", "%s:%d answers 'stats' "
          "(memcached %s, %d items cached): anyone can read cached values (sessions, tokens, query results) by key and change or "
          "flush them; with UDP enabled it is also a large DDoS amplifier." % (host, port, st["version"], items),
          {k: st.get(k) for k in ("version", "curr_items", "bytes", "curr_connections", "uptime")},
          "Bind memcached to localhost / the application network (-l), disable UDP (-U 0), enable SASL if clients support it.")
    return r.out()


# -- PostgreSQL ------------------------------------------------------------------
PG_AUTH = {0: "trust", 2: "kerberos", 3: "cleartext password", 5: "md5", 7: "gssapi", 9: "sspi", 10: "scram"}


def pg_messages(s):
    t = recv_exact(s, 1)
    ln = struct.unpack(">i", recv_exact(s, 4))[0]
    return t, recv_exact(s, ln - 4)


def pg_error(body: bytes) -> dict:
    return {p[:1].decode(): p[1:].decode("utf-8", "replace") for p in body.split(b"\x00") if p}


def audit_postgresql(host, port, args):
    r = Result(host, port, "PostgreSQL")
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(struct.pack(">ii", 8, 80877103))
        b = s.recv(1)
    except OSError:
        b = b""
    finally:
        s.close()
    if b not in (b"S", b"N"):
        return None
    r.row["tls"] = "yes" if b == b"S" else "no"
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    user = args.pg_user
    try:
        params = b"user\x00%s\x00database\x00%s\x00application_name\x00dbexposure\x00\x00" % (user.encode(), user.encode())
        s.sendall(struct.pack(">ii", 8 + len(params), 196608) + params)
        t, body = pg_messages(s)
        if t == b"R":
            code = struct.unpack(">i", body[:4])[0]
            method = PG_AUTH.get(code, "auth %d" % code)
            if code == 10:
                method = "scram (%s)" % ", ".join(x.decode() for x in body[4:].split(b"\x00") if x)
            r.row["auth"] = method
            if code == 0:
                ver = ""
                for _ in range(40):
                    t, body = pg_messages(s)
                    if t == b"S":
                        k, v = body.split(b"\x00")[:2]
                        if k == b"server_version":
                            ver = v.decode()
                    if t == b"Z":
                        break
                s.sendall(b"X\x00\x00\x00\x04")
                r.row["version"] = ver.split()[0] if ver else ""
                r.add("postgresql-trust", "critical", "PostgreSQL trust authentication", "%s:%d logged user '%s' in without a password "
                      "(pg_hba.conf 'trust' for this host; PostgreSQL %s). As a superuser that is every database and, through "
                      "COPY ... PROGRAM, command execution on the server." % (host, port, user, ver or "?"),
                      {"user": user, "version": ver}, "Replace 'trust' with scram-sha-256 in pg_hba.conf for every non-local line.")
                if r.row["version"]:
                    r.versions("PostgreSQL", r.row["version"], "postgresql", "Update PostgreSQL to a supported major release.")
            elif code == 3:
                r.add("postgresql-cleartext-auth", "medium" if r.row["tls"] == "no" else "low", "PostgreSQL asks for a cleartext password",
                      "%s:%d uses 'password' authentication for user '%s'%s: the password is sent as it is." % (
                          host, port, user, " and offers no TLS" if r.row["tls"] == "no" else ""),
                      {"user": user, "tls": r.row["tls"]}, "Use scram-sha-256 in pg_hba.conf and require TLS (hostssl).")
            elif code == 5:
                r.row["detail"] = "md5 (scram-sha-256 preferred)"
        elif t == b"E":
            e = pg_error(body)
            msg = e.get("M", "")
            r.row["auth"] = "rejected" if "pg_hba" in msg or e.get("C") == "28000" else "error"
            r.row["detail"] = msg[:100]
    except (OSError, ConnectionError, struct.error, ValueError):
        pass
    finally:
        s.close()
    if r.row["tls"] == "no" and not args.no_tls_finding:
        r.add("postgresql-no-tls", "low", "PostgreSQL without TLS", "%s:%d refuses SSLRequest: queries, results and (md5 / password) "
              "logins cross the network unencrypted." % (host, port), {}, "ssl = on in postgresql.conf; hostssl lines in pg_hba.conf.")
    return r.out()


# -- MySQL / MariaDB -------------------------------------------------------------
def audit_mysql(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        hdr = recv_exact(s, 4)
        body = recv_exact(s, int.from_bytes(hdr[:3], "little"))
    except (OSError, ConnectionError):
        return None
    finally:
        s.close()
    r = Result(host, port, "MySQL")
    if body[:1] == b"\xff":
        code = struct.unpack("<H", body[1:3])[0]
        msg = body[3:].decode("utf-8", "replace").lstrip("#")
        if code not in (1129, 1130, 1040, 1043):
            return None
        r.row.update(auth="host not allowed" if code == 1130 else "blocked", detail="error %d: %s" % (code, msg[:80]))
        return r.out()
    if body[:1] != b"\x0a":
        return None
    end = body.index(b"\x00", 1)
    raw = body[1:end].decode("latin-1")
    p = end + 1 + 4 + 8 + 1
    cap = struct.unpack("<H", body[p:p + 2])[0]
    if len(body) > p + 7:
        cap |= struct.unpack("<H", body[p + 5:p + 7])[0] << 16
    plugin = ""
    m = re.search(rb"([a-z_]+_password|auth_gssapi_client|authentication_[a-z_]+|client_ed25519)\x00?$", body)
    if m:
        plugin = m.group(1).decode()
    product, ver = "MySQL", raw.split("-")[0]
    if "mariadb" in raw.lower():
        product = "MariaDB"
        ver = re.sub(r"^5\.5\.5-", "", raw).split("-")[0]
    r.row.update(engine=product, version=ver, tls="yes" if cap & 0x800 else "no", auth=plugin)
    r.row["detail"] = raw if raw != ver else ""
    if not cap & 0x800 and not args.no_tls_finding:
        r.add("mysql-no-tls", "low", "%s without TLS" % product, "%s:%d does not offer TLS (CLIENT_SSL not set): logins (%s) and every "
              "query cross the network unencrypted." % (host, port, plugin or "?"), {"capabilities": cap},
              "Configure ssl_cert / ssl_key and require_secure_transport = ON.")
    if plugin == "mysql_old_password":
        r.add("mysql-old-password", "medium", "MySQL pre-4.1 password hashing", "%s:%d announces mysql_old_password, a broken hash." % (host, port),
              {"plugin": plugin}, "Move accounts to caching_sha2_password / mysql_native_password.")
    r.versions(product, ver, product.lower(), "Update %s to a supported release." % product, banner=raw)
    return r.out()


# -- Microsoft SQL Server --------------------------------------------------------
ENCRYPTION = {0: "off (login only)", 1: "on", 2: "not supported", 3: "required"}


def prelogin() -> bytes:
    opts = [(0, b"\x00" * 6), (1, b"\x00"), (2, b"\x00"), (3, b"\x00" * 4), (4, b"\x00")]
    off = len(opts) * 5 + 1
    head, data = b"", b""
    for tok, val in opts:
        head += struct.pack(">BHH", tok, off + len(data), len(val))
        data += val
    payload = head + b"\xff" + data
    return struct.pack(">BBHHBB", 0x12, 1, 8 + len(payload), 0, 0, 0) + payload


def parse_prelogin(p: bytes) -> dict:
    out, i = {}, 0
    while i < len(p) and p[i] != 0xFF:
        tok, off, ln = struct.unpack(">BHH", p[i:i + 5])
        out[tok] = p[off:off + ln]
        i += 5
    return out


def browser(host: str, timeout: float) -> list[dict]:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(min(timeout, 2.0))
    try:
        s.sendto(b"\x03", (host, 1434))
        data, _ = s.recvfrom(65535)
    except OSError:
        return []
    finally:
        s.close()
    if data[:1] != b"\x05":
        return []
    out = []
    for chunk in data[3:].decode("latin-1").split(";;"):
        parts = chunk.split(";")
        if len(parts) >= 2:
            d = dict(zip(parts[0::2], parts[1::2]))
            if d.get("ServerName"):
                out.append(d)
    return out


def audit_mssql(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(prelogin())
        hdr = recv_exact(s, 8)
        if hdr[0] != 0x04:
            return None
        body = recv_exact(s, struct.unpack(">H", hdr[2:4])[0] - 8)
        opts = parse_prelogin(body)
    except (OSError, ConnectionError, struct.error):
        return None
    finally:
        s.close()
    if 0 not in opts or len(opts[0]) < 4:
        return None
    v = opts[0]
    ver = "%d.%d.%d" % (v[0], v[1], struct.unpack(">H", v[2:4])[0])
    enc = opts.get(1, b"\xff")[0] if opts.get(1) else 0xFF
    r = Result(host, port, "SQL Server")
    r.row.update(version=ver, tls=ENCRYPTION.get(enc, "?"))
    insts = [] if args.no_browser else browser(host, args.timeout)
    if insts:
        r.row["detail"] = "instances: " + ", ".join("%s\\%s (%s, tcp %s)" % (i.get("ServerName"), i.get("InstanceName"), i.get("Version"),
                                                                            i.get("tcp", "-")) for i in insts[:5])
        r.add("mssql-browser", "info", "SQL Server Browser lists instances", "UDP 1434 on %s answers with %d instance(s): %s. Named "
              "instances and their dynamic ports become reachable targets." % (host, len(insts), r.row["detail"][11:]),
              {"instances": insts}, "Disable the SQL Server Browser service where named instances use fixed ports, or firewall UDP 1434.")
    if enc == 2:
        r.add("mssql-no-encryption", "medium", "SQL Server without encryption support", "%s:%d answers PRELOGIN with ENCRYPT_NOT_SUP: the "
              "whole session, including the login packet with its trivially reversible password obfuscation, crosses the network "
              "in the clear." % (host, port), {"encryption": enc}, "Install a certificate and set Force Encryption = Yes.")
    elif enc == 0 and not args.no_tls_finding:
        r.add("mssql-login-only-encryption", "low", "SQL Server encrypts only the login", "%s:%d answers PRELOGIN with ENCRYPT_OFF: "
              "only the login packet is encrypted; queries and results cross the network in the clear." % (host, port),
              {"encryption": enc}, "Set Force Encryption = Yes (or Force Strict Encryption on SQL Server 2022).")
    r.versions("Microsoft SQL Server", ver, "mssql", "Move to a supported SQL Server release and the latest CU / GDR.")
    return r.out()


# -- Oracle TNS listener ---------------------------------------------------------
def tns_connect(data: str) -> bytes:
    d = data.encode()
    body = struct.pack(">HHHHHHHHHHIBB", 0x0136, 0x012C, 0, 0x0800, 0x7FFF, 0x7F08, 0, 1, len(d), 58, 0, 0, 0)
    body += b"\x00" * (50 - len(body))
    return struct.pack(">HHBBH", 8 + len(body) + len(d), 0, 1, 0, 0) + body + d


def vsnnum(n: int) -> str:
    return "%d.%d.%d.%d.%d" % (n >> 24, (n >> 20) & 0xF, (n >> 12) & 0xFF, (n >> 8) & 0xF, n & 0xFF)


def audit_oracle(host, port, args):
    try:
        s = connect(host, port, args.timeout)
    except OSError:
        return None
    try:
        s.sendall(tns_connect("(CONNECT_DATA=(COMMAND=VERSION))"))
        hdr = recv_exact(s, 8)
        ln, _, typ = struct.unpack(">HHB", hdr[:5])
        body = recv_exact(s, max(0, ln - 8)) if ln > 8 else b""
        more = b""
        try:
            s.settimeout(1.0)
            while len(more) < 8192:
                c = s.recv(4096)
                if not c:
                    break
                more += c
        except OSError:
            pass
    except (OSError, ConnectionError, struct.error):
        return None
    finally:
        s.close()
    if typ not in (2, 4, 5, 11, 6):
        return None
    text = (body + more).decode("latin-1", "replace")
    r = Result(host, port, "Oracle TNS")
    ver = ""
    m = re.search(r"Version (\d+\.\d+\.\d+\.\d+(?:\.\d+)?)", text)
    if m:
        ver = m.group(1)
    m2 = re.search(r"VSNNUM=(\d+)", text)
    if not ver and m2:
        ver = vsnnum(int(m2.group(1)))
    err = re.search(r"ERR=(\d+)", text)
    r.row.update(version=ver, detail=("ERR=%s" % err.group(1)) if err else "")
    if m and not (err and err.group(1) != "0"):
        major = int(ver.split(".")[0])
        if major < 10:
            r.add("oracle-listener-unprotected", "high", "Oracle listener answers remote commands", "%s:%d answered the VERSION "
                  "command with its banner (%s). Before 10g the listener had no password by default and accepted remote "
                  "administration (SET LOG_FILE, STOP)." % (host, port, text.strip()[:120]), {"version": ver},
                  "Set a listener password / ADMIN_RESTRICTIONS_LISTENER=ON, or upgrade.")
    if ver:
        r.versions("Oracle Database", ".".join(ver.split(".")[:4]), "oracle", "Upgrade to a supported Oracle Database release (19c / 23ai).")
    return r.out()


# -- Cassandra -------------------------------------------------------------------
def cql_frame(version: int, opcode: int, body: bytes) -> bytes:
    return struct.pack(">BBhBi", version, 0, 0, opcode, len(body)) + body


def audit_cassandra(host, port, args):
    for pv in (4, 3):
        try:
            s = connect(host, port, args.timeout)
        except OSError:
            return None
        try:
            body = struct.pack(">H", 1) + struct.pack(">H", 11) + b"CQL_VERSION" + struct.pack(">H", 5) + b"3.0.0"
            s.sendall(cql_frame(pv, 0x01, body))
            hdr = recv_exact(s, 9)
            ver, _, _, op, ln = struct.unpack(">BBhBi", hdr)
            payload = recv_exact(s, ln) if 0 < ln < 1 << 20 else b""
        except (OSError, ConnectionError, struct.error):
            return None
        finally:
            s.close()
        if not ver & 0x80:
            return None
        if op == 0x00 and pv == 4:
            continue
        r = Result(host, port, "Cassandra")
        r.row["detail"] = "native protocol v%d" % pv
        if op == 0x02:
            r.row["auth"] = "none"
            r.add("cassandra-no-auth", "high", "Cassandra without authentication", "%s:%d answers CQL STARTUP with READY "
                  "(AllowAllAuthenticator): anyone can read and change every keyspace." % (host, port), {"protocol": pv},
                  "authenticator: PasswordAuthenticator and authorizer: CassandraAuthorizer in cassandra.yaml.")
        elif op == 0x03:
            n = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 0
            r.row["auth"] = payload[2:2 + n].decode("latin-1").rsplit(".", 1)[-1] or "required"
        else:
            r.row["auth"] = "?"
        return r.out()
    return None


# -- HTTP data stores ------------------------------------------------------------
def http_req(host: str, port: int, path: str, timeout: float, tls: bool = False, method: str = "GET", body: bytes = None,
             ctype: str = ""):
    """-> (status, headers dict lower-case, body text) or None."""
    try:
        raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
        raw.settimeout(timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host if not core_is_ip(host) else None)
        c = http.client.HTTPConnection(host, port, timeout=timeout) if not tls else http.client.HTTPSConnection(host, port, timeout=timeout)
        c.sock = raw
        hdrs = {"Connection": "close", "User-Agent": "dbexposure/" + __version__}
        if ctype:
            hdrs["Content-Type"] = ctype
        c.request(method, path, body=body, headers=hdrs)
        resp = c.getresponse()
        body = resp.read(1 << 20).decode("utf-8", "replace")
        c.close()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None


def core_is_ip(h: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in h else socket.AF_INET, h)
        return True
    except OSError:
        return False


def get(host, port, path, args, state):
    """HTTP first, HTTPS when the plain request fails (Elasticsearch 8 / secured clusters)."""
    if state.get("tls") is None:
        r = http_req(host, port, path, args.timeout)
        if r is not None and not (r[0] == 400 and "https" in r[2].lower()):
            state["tls"] = False
            return r
        r2 = http_req(host, port, path, args.timeout, tls=True)
        if r2 is not None:
            state["tls"] = True
            return r2
        state["tls"] = False
        return r
    return http_req(host, port, path, args.timeout, tls=state["tls"])


def as_json(r):
    try:
        return json.loads(r[2]) if r and r[2].strip()[:1] in "{[" else None
    except ValueError:
        return None


def audit_elasticsearch(host, port, args):
    st: dict = {}
    r0 = get(host, port, "/", args, st)
    if not r0:
        return None
    j = as_json(r0)
    secured = r0[0] == 401 and ("security_exception" in r0[2] or "security" in r0[1].get("www-authenticate", "").lower())
    if not secured and not (isinstance(j, dict) and ("cluster_name" in j and "version" in j)):
        return None
    r = Result(host, port, "Elasticsearch")
    r.row["tls"] = "yes" if st.get("tls") else "no"
    if secured:
        r.row["auth"] = "required"
        return r.out()
    v = j.get("version", {})
    dist = v.get("distribution", "")
    if dist == "opensearch":
        r.row["engine"] = "OpenSearch"
    ver = v.get("number", "")
    r.row.update(version=ver, auth="none")
    idx = as_json(get(host, port, "/_cat/indices?format=json&bytes=b", args, st)) or []
    idx = [i for i in idx if isinstance(i, dict)]
    user = [i for i in idx if not str(i.get("index", "")).startswith(".")]
    docs = sum(int(i.get("docs.count") or 0) for i in user)
    r.row["detail"] = "cluster '%s', %d indices, %d docs" % (j.get("cluster_name", ""), len(user), docs)
    r.add("elasticsearch-no-auth", "high", "%s without authentication" % r.row["engine"], "%s:%d answers the REST API without "
          "credentials (%s %s, cluster '%s'): %d indices / %d documents can be searched, changed or deleted by anyone%s." % (
              host, port, r.row["engine"], ver, j.get("cluster_name", ""), len(user), docs,
              " — " + ", ".join(str(i.get("index")) for i in user[:10]) if user else ""),
          {"version": ver, "cluster": j.get("cluster_name"), "indices": [{"index": i.get("index"), "docs": i.get("docs.count"),
                                                                           "bytes": i.get("store.size")} for i in user[:50]]},
          "Enable security (xpack.security.enabled: true / the OpenSearch security plugin) with TLS; bind to the application network.")
    if dist != "opensearch":
        r.versions("Elasticsearch", ver, "elasticsearch", "Update Elasticsearch to a supported release.")
    return r.out()


def audit_couchdb(host, port, args):
    st: dict = {}
    r0 = get(host, port, "/", args, st)
    j = as_json(r0)
    if not (isinstance(j, dict) and "couchdb" in j):
        return None
    r = Result(host, port, "CouchDB")
    ver = j.get("version", "")
    r.row.update(version=ver, tls="yes" if st.get("tls") else "no")
    sess = as_json(get(host, port, "/_session", args, st)) or {}
    roles = (sess.get("userCtx") or {}).get("roles") or []
    dbs = get(host, port, "/_all_dbs", args, st)
    names = as_json(dbs) if dbs and dbs[0] == 200 else None
    if "_admin" in roles:
        r.row["auth"] = "admin party"
        r.add("couchdb-admin-party", "critical", "CouchDB 'admin party': anonymous administrator", "%s:%d treats anonymous requests "
              "as _admin (CouchDB %s, no admin account configured): anyone can read, change and delete every database, create "
              "users and change the configuration%s." % (host, port, ver, " (%d databases)" % len(names) if isinstance(names, list) else ""),
              {"version": ver, "roles": roles, "databases": names[:100] if isinstance(names, list) else None},
              "Create an admin account (CouchDB 3 refuses to start without one); bind to the application network.")
    elif isinstance(names, list):
        r.row["auth"] = "none (read)"
        r.add("couchdb-no-auth", "high", "CouchDB databases listed without authentication", "%s:%d lists %d databases to anonymous "
              "users (%s)." % (host, port, len(names), ", ".join(names[:10])), {"databases": names[:100]},
              "[chttpd] require_valid_user = true; per-database _security members.")
    else:
        r.row["auth"] = "required"
    if isinstance(names, list):
        r.row["detail"] = "%d databases" % len(names)
    r.versions("CouchDB", ver, "couchdb", "Update CouchDB to a supported 3.x release.")
    return r.out()


def audit_clickhouse(host, port, args):
    st: dict = {}
    r0 = get(host, port, "/", args, st)
    if not r0 or not (r0[2].startswith("Ok.") or "clickhouse" in str(r0[1]).lower()):
        return None
    r = Result(host, port, "ClickHouse")
    r.row["tls"] = "yes" if st.get("tls") else "no"
    q = get(host, port, "/?query=SELECT%20version()", args, st)
    if q and q[0] == 200 and re.match(r"^\d+\.\d+", q[2].strip()):
        ver = q[2].strip()
        dbs = get(host, port, "/?query=SHOW%20DATABASES", args, st)
        names = [x for x in (dbs[2].split() if dbs and dbs[0] == 200 else []) if x not in ("INFORMATION_SCHEMA", "information_schema", "system")]
        r.row.update(version=ver, auth="none", detail="%d databases" % len(names))
        r.add("clickhouse-no-auth", "high", "ClickHouse without authentication", "%s:%d runs queries for the 'default' user without a "
              "password (ClickHouse %s): databases %s are readable and writable by anyone." % (host, port, ver, ", ".join(names[:10]) or "-"),
              {"version": ver, "databases": names[:100]}, "Set a password for the default user (users.xml) or restrict it to localhost.")
    else:
        r.row["auth"] = "required"
    return r.out()


def audit_influxdb(host, port, args):
    st: dict = {}
    p = get(host, port, "/ping", args, st)
    if not p or "x-influxdb-version" not in p[1]:
        return None
    ver = p[1]["x-influxdb-version"].lstrip("v")
    r = Result(host, port, "InfluxDB")
    r.row.update(version=ver, tls="yes" if st.get("tls") else "no")
    if ver.startswith("1."):
        q = get(host, port, "/query?q=SHOW%20DATABASES", args, st)
        j = as_json(q) if q and q[0] == 200 else None
        if j and "results" in j:
            names = [v[0] for res in j["results"] for s in (res.get("series") or []) for v in (s.get("values") or [])]
            r.row.update(auth="none", detail="%d databases" % len(names))
            r.add("influxdb-no-auth", "high", "InfluxDB without authentication", "%s:%d answers InfluxQL without credentials "
                  "(InfluxDB %s, auth-enabled = false): databases %s are readable and writable by anyone." % (
                      host, port, ver, ", ".join(names[:10]) or "-"), {"version": ver, "databases": names[:100]},
                  "auth-enabled = true in [http] and create an admin user.")
        else:
            r.row["auth"] = "required"
    else:
        sj = as_json(get(host, port, "/api/v2/setup", args, st)) or {}
        if sj.get("allowed") is True:
            r.row.update(auth="setup open", detail="initial setup not done")
            r.add("influxdb-setup-open", "critical", "InfluxDB initial setup not completed", "%s:%d (InfluxDB %s) reports "
                  "/api/v2/setup allowed=true: the first visitor creates the initial admin user, organisation and token." % (host, port, ver),
                  {"version": ver}, "Run influx setup now, or stop the instance until it is configured.")
        else:
            r.row["auth"] = "token"
    return r.out()


def audit_neo4j(host, port, args):
    st: dict = {"tls": True} if port == 7473 else {}
    r0 = get(host, port, "/", args, st)
    j = as_json(r0)
    if not (isinstance(j, dict) and ("neo4j_version" in j or "bolt_direct" in j or "bolt" in j or "data" in j)):
        return None
    r = Result(host, port, "Neo4j")
    r.row["tls"] = "yes" if st.get("tls") else "no"
    ver = str(j.get("neo4j_version", ""))
    r.row["version"] = ver
    db = "neo4j"
    tx = http_req(host, port, "/db/%s/tx/commit" % db, args.timeout, tls=bool(st.get("tls")), method="POST",
                  body=b'{"statements":[]}', ctype="application/json")
    if tx and tx[0] == 404:                                   # Neo4j 3.x
        tx = http_req(host, port, "/db/data/transaction/commit", args.timeout, tls=bool(st.get("tls")), method="POST",
                      body=b'{"statements":[]}', ctype="application/json")
    if tx and tx[0] == 200 and '"errors"' in tx[2]:
        r.row["auth"] = "none"
        r.row["detail"] = "%s edition, bolt %s" % (j.get("neo4j_edition", "?"), j.get("bolt_direct") or j.get("bolt") or "-")
        r.add("neo4j-no-auth", "critical", "Neo4j without authentication", "%s:%d accepts Cypher transactions without credentials "
              "(Neo4j %s, an empty transaction was committed to check): anyone on the network can read, change or delete the graph, "
              "and with APOC procedures read files or make requests from the server." % (host, port, ver or "?"),
              {"version": ver, "edition": j.get("neo4j_edition"), "bolt": j.get("bolt_direct") or j.get("bolt")},
              "Set dbms.security.auth_enabled=true (the default), change the neo4j password, bind the HTTP / Bolt connectors to the "
              "application network.")
    elif tx and tx[0] in (401, 403):
        r.row["auth"] = "required"
    if ver:
        r.versions("Neo4j", ver, "neo4j", "Update Neo4j to a supported release.")
    return r.out()


AUDITS = {"redis": audit_redis, "mongodb": audit_mongodb, "memcached": audit_memcached, "postgresql": audit_postgresql,
          "mysql": audit_mysql, "mssql": audit_mssql, "oracle": audit_oracle, "cassandra": audit_cassandra,
          "elasticsearch": audit_elasticsearch, "couchdb": audit_couchdb, "clickhouse": audit_clickhouse, "influxdb": audit_influxdb,
          "neo4j": audit_neo4j}


def engine_for(t: core.Target, forced: str | None):
    return forced or SERVICES.get((t.service or "").lower()) or PORTS.get(t.port)


def audit(t: core.Target, args):
    eng = engine_for(t, args.engine)
    if not eng:
        core.debug("%s:%d: no engine for this port (use --engine)" % (t.host, t.port))
        return None
    return AUDITS[eng](t.host, t.port, args)


async def run(args) -> int:
    CONNECT_TIMEOUT[0] = args.connect_timeout
    targets = core.build_targets(args, services=tuple(SERVICES), ports=tuple(PORTS))
    targets = core.with_ports(targets, args.ports or list(PORTS))
    if args.engine is None:
        targets = [t for t in targets if engine_for(t, None)]
    report = core.Report("dbexposure", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "ports")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("engine", "ENGINE"), ("version", "VERSION"), ("auth", "AUTH"), ("tls", "TLS"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("dbexposure", "Database exposure audit: unauthenticated Redis / MongoDB / Memcached / Elasticsearch / CouchDB "
                         "/ Cassandra / ClickHouse / InfluxDB, PostgreSQL trust, missing TLS, SQL Server / Oracle versions. Metadata "
                         "queries only; no password is tried.", __version__,
                         epilog="examples:\n  dbexposure 10.0.0.0/24\n  dbexposure --from portprobe.json -o db.json\n"
                                "  dbexposure 10.0.5.20:16379 --engine redis")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: every engine's default port)")
    g.add_argument("--engine", choices=sorted(AUDITS), help="treat every target as this engine (for non-default ports)")
    g.add_argument("--pg-user", default="postgres", help="PostgreSQL user for the authentication-method check (default postgres)")
    g.add_argument("--no-browser", action="store_true", help="do not query the SQL Server Browser (UDP 1434)")
    g.add_argument("--no-tls-finding", action="store_true", help="do not report missing TLS (PostgreSQL, MySQL, SQL Server login-only)")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
