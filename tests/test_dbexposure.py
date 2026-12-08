import argparse
import socket
import struct

import fake_db as fd

from dbexposure import _core as core
from dbexposure import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, engine=None, pg_user="postgres", no_browser=True, no_tls_finding=False)
    a.__dict__.update(kw)
    return a


def run(handler, engine, **kw):
    s = fd.serve(0, handler, "127.0.0.1")
    try:
        return cli.audit(core.Target("127.0.0.1", s.getsockname()[1]), args(engine=engine, **kw))
    finally:
        s.close()


def checks(res):
    return {f.check: f for f in res[1]}


# -- Redis ---------------------------------------------------------------------------
def redis(mode="open", config=True):
    def h(c):
        f = c.makefile("rb")
        while True:
            cmd = cli.resp_read(f)
            if not isinstance(cmd, list):
                return
            if mode == "auth":
                c.sendall(b"-NOAUTH Authentication required.\r\n")
            elif mode == "protected":
                c.sendall(b"-DENIED Redis is running in protected mode because protected mode is enabled\r\n")
                return
            elif cmd[0] == "INFO":
                txt = "# Server\r\nredis_version:5.0.7\r\nos:Linux 5.4.0 x86_64\r\n# Replication\r\nrole:master\r\n" \
                      "# Keyspace\r\ndb0:keys=12,expires=0,avg_ttl=0\r\ndb3:keys=3,expires=0,avg_ttl=0\r\n"
                c.sendall(b"$%d\r\n%s\r\n" % (len(txt), txt.encode()))
            elif cmd[0] == "CONFIG":
                c.sendall(b"*2\r\n$3\r\ndir\r\n$14\r\n/var/lib/redis\r\n" if config else b"-ERR unknown command 'CONFIG'\r\n")
    return h


def test_redis_open():
    res = run(redis(), "redis")
    c = checks(res)
    assert res[0][0]["version"] == "5.0.7" and "15 keys" in res[0][0]["detail"]
    assert c["redis-no-auth"].severity == "critical" and "/var/lib/redis" in c["redis-no-auth"].detail
    assert "redis-eol" in c and "redis-cve-2025-49844" in c


def test_redis_config_renamed():
    c = checks(run(redis(config=False), "redis"))
    assert "CONFIG is renamed" in c["redis-no-auth"].detail


def test_redis_auth_and_protected():
    res = run(redis("auth"), "redis")
    assert res[0][0]["auth"] == "required" and not res[1]
    res = run(redis("protected"), "redis")
    assert res[0][0]["auth"] == "protected mode" and not res[1]


# -- MongoDB -------------------------------------------------------------------------
def mongo(auth=False, wire=9, version="4.4.10", compression=("snappy", "zlib")):
    def h(c):
        while True:
            hdr = c.recv(16)
            if len(hdr) < 16:
                return
            ln, rid, _, op = struct.unpack("<iiii", hdr)
            body = cli.recv_exact(c, ln - 16)
            if op == 2004:
                q = cli.bson_decode(body, 4 + body[4:].index(b"\x00") + 1 + 8)
            else:
                q = cli.bson_decode(body, 5)
            name = next(iter(q))
            if name == "isMaster":
                d = {"ismaster": True, "maxWireVersion": wire, "ok": 1}
                req = q.get("compression") or []
                agreed = [x for x in req if x in compression]
                if agreed:
                    d["compression"] = agreed
            elif name == "buildInfo":
                d = {"version": version, "ok": 1}
            elif name == "listDatabases":
                d = {"ok": 0, "errmsg": "command listDatabases requires authentication", "code": 13} if auth else \
                    {"databases": [{"name": "admin", "sizeOnDisk": 40960}, {"name": "crm", "sizeOnDisk": 3000000}], "ok": 1}
            else:
                d = {"ok": 0}
            doc = cli.bson_encode(d)
            if op == 2004:
                out = struct.pack("<iqii", 0, 0, 0, 1) + doc
                c.sendall(struct.pack("<iiii", 16 + len(out), 1, rid, 1) + out)
            else:
                out = struct.pack("<I", 0) + b"\x00" + doc
                c.sendall(struct.pack("<iiii", 16 + len(out), 1, rid, 2013) + out)
    return h


def test_mongo_open_with_zlib():
    res = run(mongo(), "mongodb")
    c = checks(res)
    assert c["mongodb-no-auth"].evidence["user_databases"] == ["crm"]
    bleed = c["mongodb-cve-2025-14847"]
    assert bleed.severity == "high" and "zlib compression is enabled" in bleed.detail


def test_mongo_without_zlib_drops_conditional_cve():
    c = checks(run(mongo(compression=("snappy",)), "mongodb"))
    assert "mongodb-cve-2025-14847" not in c


def test_mongo_auth_and_legacy_wire():
    res = run(mongo(auth=True, wire=5, version="3.4.24"), "mongodb")
    c = checks(res)
    assert res[0][0]["auth"] == "required" and "mongodb-no-auth" not in c and "mongodb-eol" in c


def test_bson_roundtrip():
    d = {"a": 1, "b": "x", "c": {"d": True}, "e": [1, "two"]}
    assert cli.bson_decode(cli.bson_encode(d)) == d


# -- Memcached / MySQL ---------------------------------------------------------------
def memcached(items=5):
    def h(c):
        c.recv(64)
        c.sendall(b"STAT pid 1\r\nSTAT version 1.4.15\r\nSTAT curr_items %d\r\nSTAT bytes 2048\r\nEND\r\n" % items)
    return h


def test_memcached():
    c = checks(run(memcached(), "memcached"))
    assert c["memcached-no-auth"].severity == "high"
    assert checks(run(memcached(0), "memcached"))["memcached-no-auth"].severity == "medium"


def mysql(version=b"5.5.5-10.3.39-MariaDB-0+deb10u1", ssl=False, err=None):
    def h(c):
        if err:
            body = b"\xff" + struct.pack("<H", err) + b"Host '10.0.0.5' is not allowed to connect to this MySQL server"
        else:
            cap = 0xF7FF | (0x800 if ssl else 0)
            cap &= ~0x800 if not ssl else 0xFFFF
            body = b"\x0a" + version + b"\x00" + struct.pack("<I", 7) + b"abcdefgh\x00" + struct.pack("<H", cap) + b"\x21" \
                + struct.pack("<H", 2) + struct.pack("<H", 0x81FF) + b"\x15" + b"\x00" * 10 + b"ijklmnopqrst\x00" \
                + b"mysql_native_password\x00"
        c.sendall(struct.pack("<I", len(body))[:3] + b"\x00" + body)
    return h


def test_mariadb_without_tls():
    res = run(mysql(), "mysql")
    row, c = res[0][0], checks(res)
    assert row["engine"] == "MariaDB" and row["version"] == "10.3.39" and row["tls"] == "no" and row["auth"] == "mysql_native_password"
    assert "mysql-no-tls" in c and "mariadb-eol" in c


def test_mysql_tls_and_host_blocked():
    res = run(mysql(b"8.0.36", ssl=True), "mysql")
    assert res[0][0]["tls"] == "yes" and "mysql-no-tls" not in checks(res)
    res = run(mysql(err=1130), "mysql")
    assert res[0][0]["auth"] == "host not allowed" and not res[1]


# -- PostgreSQL ----------------------------------------------------------------------
def test_postgres_trust():
    res = run(fd.postgres(0), "postgresql")
    c = checks(res)
    assert c["postgresql-trust"].severity == "critical" and res[0][0]["version"] == "9.6.24"
    assert "postgresql-no-tls" in c and "postgresql-eol" in c


def test_postgres_methods():
    c = checks(run(fd.postgres(3), "postgresql"))
    assert c["postgresql-cleartext-auth"].severity == "medium"
    res = run(fd.postgres(10, ssl=True), "postgresql")
    assert res[0][0]["auth"].startswith("scram") and not res[1]
    res = run(fd.postgres(-1, ssl=True), "postgresql")
    assert res[0][0]["auth"] == "rejected" and "pg_hba" in res[0][0]["detail"]


# -- SQL Server / Oracle / Cassandra -------------------------------------------------
def test_mssql_encryption_levels():
    c = checks(run(fd.mssql(enc=2), "mssql"))
    assert c["mssql-no-encryption"].severity == "medium" and "mssql-eol" in c
    c = checks(run(fd.mssql((15, 0, 4335), enc=0), "mssql"))
    assert "mssql-login-only-encryption" in c and "mssql-eol" not in c
    assert not run(fd.mssql((16, 0, 1000), enc=1), "mssql")[1]


def test_mssql_browser():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("127.0.0.1", 1434))
    except OSError:
        return  # port in use / not permitted: covered by the lab run
    import threading
    threading.Thread(target=fd.mssql_browser, args=(u,), daemon=True).start()
    try:
        insts = cli.browser("127.0.0.1", 2)
    finally:
        u.close()
    assert [i["InstanceName"] for i in insts] == ["MSSQLSERVER", "FINANCE"] and insts[1]["tcp"] == "49712"


def test_oracle_vsnnum_and_old_banner():
    res = run(fd.oracle(), "oracle")
    c = checks(res)
    assert res[0][0]["version"] == "11.2.0.2.0" and c["oracle-cve-2012-1675"].severity == "medium" and "oracle-eol" in c
    res = run(fd.oracle(banner="TNSLSNR for Linux: Version 9.2.0.1.0 - Production"), "oracle")
    assert checks(res)["oracle-listener-unprotected"].severity == "high"
    assert cli.vsnnum(0x13000000) == "19.0.0.0.0"


def test_cassandra():
    assert checks(run(fd.cassandra(), "cassandra"))["cassandra-no-auth"].severity == "high"
    res = run(fd.cassandra(auth=True, max_version=3), "cassandra")
    assert res[0][0]["auth"] == "PasswordAuthenticator" and res[0][0]["detail"] == "native protocol v3" and not res[1]


# -- HTTP stores ---------------------------------------------------------------------
def test_elasticsearch():
    res = run(fd.http_handler(fd.ES), "elasticsearch")
    c = checks(res)
    f = c["elasticsearch-no-auth"]
    assert f.severity == "high" and "customers" in f.detail and ".kibana" not in f.detail
    assert "elasticsearch-eol" in c
    res = run(fd.http_handler(fd.ES_SECURED), "elasticsearch")
    assert res[0][0]["auth"] == "required" and not res[1]


def test_opensearch_and_not_es():
    os_ = {"/": (200, {"cluster_name": "c", "version": {"number": "2.11.0", "distribution": "opensearch"}}, {}), "/_cat/indices": (200, [], {})}
    res = run(fd.http_handler(os_), "elasticsearch")
    assert res[0][0]["engine"] == "OpenSearch" and "elasticsearch-eol" not in checks(res)
    assert run(fd.http_handler({"/": (200, "<html>hi</html>", {})}), "elasticsearch") is None


def test_couchdb():
    c = checks(run(fd.http_handler(fd.COUCH), "couchdb"))
    assert c["couchdb-admin-party"].severity == "critical" and "couchdb-cve-2017-12635" in c
    res = run(fd.http_handler(fd.COUCH_LOCKED), "couchdb")
    assert res[0][0]["auth"] == "required" and not res[1]


def test_clickhouse():
    c = checks(run(fd.http_handler(fd.clickhouse()), "clickhouse"))
    assert "analytics" in c["clickhouse-no-auth"].detail and "system" not in c["clickhouse-no-auth"].evidence["databases"]
    res = run(fd.http_handler(fd.clickhouse(password=True)), "clickhouse")
    assert res[0][0]["auth"] == "required" and not res[1]


def test_influxdb():
    c = checks(run(fd.http_handler(fd.influx()), "influxdb"))
    assert c["influxdb-no-auth"].evidence["databases"] == ["_internal", "telegraf"]
    res = run(fd.http_handler(fd.influx(auth=True)), "influxdb")
    assert res[0][0]["auth"] == "required"
    c = checks(run(fd.http_handler(fd.influx("v2.7.4")), "influxdb"))
    assert c["influxdb-setup-open"].severity == "critical"
    assert not run(fd.http_handler(fd.influx("2.7.4", setup=False)), "influxdb")[1]


# -- dispatch ------------------------------------------------------------------------
def test_engine_selection_and_closed_port():
    assert cli.engine_for(core.Target("h", 6379), None) == "redis"
    assert cli.engine_for(core.Target("h", 16379, "redis"), None) == "redis"
    assert cli.engine_for(core.Target("h", 12345), None) is None
    assert cli.engine_for(core.Target("h", 6379), "mongodb") == "mongodb"
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    old = cli.CONNECT_TIMEOUT[0]
    cli.CONNECT_TIMEOUT[0] = 0.3                     # Windows retries a refused SYN for ~2 s otherwise
    try:
        for eng in cli.AUDITS:
            assert cli.audit(core.Target("127.0.0.1", port), args(engine=eng, timeout=0.3)) is None, eng
    finally:
        cli.CONNECT_TIMEOUT[0] = old


def test_wrong_protocol_is_none():
    for eng in ("redis", "mongodb", "memcached", "mysql", "mssql", "oracle", "cassandra", "postgresql"):
        assert run(fd.http_handler(fd.ES), eng, timeout=0.4) is None, eng


# -- final-pass additions: Sentinel, TLS retry, Neo4j --------------------------------
import os
import shutil
import ssl
import subprocess
import tempfile

import pytest


def sentinel_handler(c):
    f = c.makefile("rb")
    while True:
        cmd = cli.resp_read(f)
        if not isinstance(cmd, list):
            return
        if cmd[0] == "INFO":
            txt = "# Server\r\nredis_version:7.0.15\r\nredis_mode:sentinel\r\n"
            c.sendall(b"$%d\r\n%s\r\n" % (len(txt), txt.encode()))
        elif cmd[:2] == ["SENTINEL", "MASTERS"]:
            fields = ["name", "mymaster", "ip", "10.0.0.7", "port", "6379"]
            c.sendall(b"*1\r\n*6\r\n" + b"".join(b"$%d\r\n%s\r\n" % (len(x), x.encode()) for x in fields))


def test_redis_sentinel():
    res = run(sentinel_handler, "redis")
    assert res[0][0]["engine"] == "Redis Sentinel" and res[0][0]["detail"] == "masters: mymaster 10.0.0.7:6379"
    c = checks(res)
    assert set(c) == {"redis-sentinel-no-auth"} and c["redis-sentinel-no-auth"].severity == "high"


@pytest.fixture(scope="module")
def tls_ctx():
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl not available to make a throwaway test certificate")
    d = tempfile.mkdtemp()
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    r = subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1",
                        "-subj", "/CN=test"], capture_output=True)
    if r.returncode:
        pytest.skip("openssl could not make a certificate")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    yield ctx
    shutil.rmtree(d, ignore_errors=True)


def tls_only(ctx, handler):
    def h(c):
        try:
            t = ctx.wrap_socket(c, server_side=True)
        except (OSError, ssl.SSLError):
            return                                   # a plain client: drop it, like redis tls-port / mongod requireTLS
        handler(t)
    return h


def test_redis_tls_only(tls_ctx):
    res = run(tls_only(tls_ctx, redis()), "redis")
    assert res[0][0]["tls"] == "yes" and "redis-no-auth" in checks(res)


def test_mongodb_tls_only(tls_ctx):
    res = run(tls_only(tls_ctx, mongo()), "mongodb")
    assert res[0][0]["tls"] == "yes" and "mongodb-no-auth" in checks(res)


def neo4j(auth=False):
    def routes(path, q):
        if path == "/":
            return 200, {"bolt_direct": "neo4j://10.0.0.8:7687", "transaction": "http://10.0.0.8:7474/db/{databaseName}/tx",
                         "neo4j_version": "4.4.12", "neo4j_edition": "community"}, {}
        if path == "/db/neo4j/tx/commit":
            return (401, {"errors": [{"code": "Neo.ClientError.Security.Unauthorized"}]}, {}) if auth else (200, {"results": [], "errors": []}, {})
        return 404, "", {}
    return fd.http_handler(routes)


def test_neo4j():
    res = run(neo4j(), "neo4j")
    assert res[0][0]["version"] == "4.4.12" and res[0][0]["auth"] == "none"
    assert checks(res)["neo4j-no-auth"].severity == "critical"
    res = run(neo4j(auth=True), "neo4j")
    assert res[0][0]["auth"] == "required" and "neo4j-no-auth" not in checks(res)
