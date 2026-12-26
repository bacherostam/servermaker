#!/usr/bin/env python3
"""Run only inside a fresh, offline Linux network namespace. Use a verified 3x-ui 3.12.0 tree."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import secrets
import signal
import panel_node as pn
import panel_setup as setup
import pair_route as route
import relay_policy as policy
import servermaker as sm


def execute(*args, **kw):
    r = sp.run(list(map(str, args)), capture_output=True, timeout=15, **kw)
    if r.returncode:
        raise RuntimeError("local command failed: " + str(args[0]) + " " + str(r.returncode))
    return r.stdout


def unpack(x):
    return json.loads(x) if isinstance(x, str) else x


def tls_fixture(folder, name, addr):
    for k in ("domain", "ip"):
        execute(
            "openssl",
            "req",
            "-new",
            "-x509",
            "-noenc",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            folder / (k + ".key"),
            "-out",
            folder / (k + ".pem"),
            "-days",
            "2",
            "-subj",
            "/CN=" + name,
            "-addext",
            "subjectAltName=" + ("IP:" + addr if k == "ip" else "DNS:" + name),
            "-addext",
            "extendedKeyUsage=serverAuth",
        )


def main(tree):
    if (
        not __debug__
        or [n for i, n in socket.if_nameindex()] != ["lo"]
        or os.readlink("/proc/1/ns/net") == os.readlink("/proc/self/ns/net")
    ):
        raise RuntimeError("requires unshare -n and enabled assertions")
    execute("ip", "link", "set", "lo", "up")
    for addr in ["172.30.18.1", "172.30.18.2", "172.30.18.3", "10.0.0.1", "11.0.0.1", "12.0.0.1", "12.0.0.2"]:
        execute("ip", "addr", "add", addr + "/32", "dev", "lo")
    if os.getuid() == 0:
        uid = tree.stat().st_uid
        assert uid != 0
        os.setgroups([])
        os.setgid(tree.stat().st_gid)
        os.setuid(uid)
    os.umask(0o077)
    binary = tree / "x-ui"
    core = tree / "bin/xray-linux-amd64"
    assert binary.is_file() and core.is_file()
    with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
        root = Path(d)

        def spawn(*args, folder=root, env=None, data=None):
            log = stack.enter_context((folder / "debug").open("ab"))
            p = sp.Popen(
                list(map(str, args)),
                cwd=folder,
                env=env,
                stdout=log,
                stderr=log,
                stdin=sp.PIPE if data else sp.DEVNULL,
                start_new_session=True,
            )

            def stop():
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
                p.wait(timeout=5)

            stack.callback(stop)
            if data:
                p.stdin.write(json.dumps(data).encode())
                p.stdin.close()
            return p

        workers = {}
        assigned = {}
        gateway = "172.30.18.1"
        for i, role in enumerate(("master", "exit", "iran")):
            folder = root / role
            folder.mkdir()
            addr = f"172.30.18.{i+1}" if i else "127.0.0.1"
            cfg = dict(
                role="exit" if not i else role,
                public=addr,
                name=role + ".example.test",
                listen=addr,
                port=pn.PANEL_PORT if i else 31629,
                api_port=31901 + i,
                path="/" + secrets.token_hex(16) + "/",
                internal={str(n): pn.secret() for n in (4, 6, 8)},
            )
            tls_fixture(folder, cfg["name"], addr)
            pn.initialize(cfg, folder, binary, "admin" if not i else "node-sync")
            if not i:
                # Disposable credentials entirely within the test fixture.
                credentials = dict(
                    panel_user="lab",
                    panel_password=secrets.token_urlsafe(27),
                    panel_path=cfg["path"],
                    panel=addr,
                    backend_tls=True,
                )
                execute(
                    binary,
                    "setting",
                    "-username",
                    "lab",
                    "-password",
                    credentials["panel_password"],
                    cwd=folder,
                    env=dict(os.environ, XUI_DB_FOLDER=str(folder), XUI_LOG_FOLDER=str(folder)),
                )
                os.environ["SSL_CERT_FILE"] = str(folder / "panel.pem")
            p = spawn(
                binary,
                folder=folder,
                env=dict(
                    os.environ,
                    XUI_DB_FOLDER=str(folder),
                    XUI_LOG_FOLDER=str(folder),
                    XUI_BIN_FOLDER="bin",
                    XUI_ENABLE_FAIL2BAN="true",
                ),
            )
            call = pn.api(cfg, folder)
            pn.retry(lambda: pn.rows(call), 12)
            print(role, "panel ready", flush=True)
            if not i:
                sm.PANEL_PORT = cfg["port"]
                session, csrf = sm.xui_session(credentials, ready_seconds=10)

                def master(path, method="GET", body=None, token=csrf):
                    return session(path, method, body, token)

                setup.check_panel(master)
                print("3x-ui IP limit setting available")
                continue
            result = pn.create_inbounds(cfg, call, folder)
            print(role, "two native inbounds", [(r["tag"], r["port"]) for r in result], flush=True)
            spawn(
                "systemd-socket-activate",
                "-l",
                gateway + ":" + str(31629 + i),
                "/usr/lib/systemd/systemd-socket-proxyd",
                addr + ":" + str(pn.PANEL_PORT),
            )
            time.sleep(0.3)
            node = pn.adopt(master, csrf, pn.descriptor(cfg, folder), role, gateway)
            assigned[role] = node
            paired = pn.retry(lambda: pn.assigned(master, role, node), 40)
            pn.advertise(master, csrf, cfg, paired)
            print(role, "synchronized with master", len(paired), flush=True)
            workers[role] = (cfg, call, folder, paired)
        print("all four present in central panel", flush=True)
        for role, (cfg, call, folder, paired) in workers.items():
            for n in pn.ROLES[role]:
                (row,) = [r for r in paired if r["port"] == 31500 + n]
                clients = unpack(row["settings"])["clients"]
                assert len(clients) == 1 and clients[0]["id"]
                print(role, n, "client verified", flush=True)
        import urllib.parse

        links = master(pn.PREFIX + "inbounds/allLinks") or []
        print("link count", len(links), flush=True)
        for link in links:
            u = urllib.parse.urlsplit(link)
            q = dict(urllib.parse.parse_qsl(u.query))
            print("QR", u.port, u.hostname, q.get("sni"), q.get("type"), q.get("security"), flush=True)
        setup.verify_links(master, [data[0] for data in workers.values()])
        # Parse the exact production gateway policies with the real core. No external traffic.
        ranges = [f"11.{i//256}.{i%256}.0/24" for i in range(1100)]
        row = dict(sni="iran.example.test", client_id=pn.secret(), path="/fake-ws")
        (root / "sermake-domain.dat").write_bytes(policy.domain_asset(["example.ir"]))
        shared = pn.secret()
        for role in workers:
            s = dict(
                role=role,
                block="10.0.0.0/30",
                ip="1.1.1.1",
                direct=dict(zone="example.test", zone_id="f" * 32),
            )
            cfg = setup.app_config(s, dict(email="x@example.test"), role + ".example.test", shared)
            cfg["internal"] = workers[role][0]["internal"]
            template = (
                route.exit_config(row, ranges, [])
                if role == "exit"
                else policy.iran_gateway(row, "10.0.0.1", ranges, [], route.NAMES)
            )
            for n, raw in setup.gateways(cfg, template):
                execute(
                    core,
                    "run",
                    "-test",
                    "-c",
                    "stdin:",
                    input=raw,
                    env=dict(os.environ, XRAY_LOCATION_ASSET=str(root)),
                )
                print("Xray production policy", n, "parsed")
                # Stand in for sm-pair with lo. All destinations are assigned inside this namespace.
                c = json.loads(raw)
                c["dns"] = {"hosts": {"fixture.ir": "12.0.0.2"}, "servers": ["localhost"]}
                for out in c["outbounds"]:
                    if out["tag"] in ("private-exit", "to-de"):
                        out["streamSettings"]["sockopt"]["interface"] = "lo"
                    if out["tag"] == "to-de":
                        out["streamSettings"]["tlsSettings"].update(
                            disableSystemRoot=True,
                            certificates=[
                                dict(usage="verify", certificateFile=str(root / "iran/domain.pem"))
                            ],
                        )
                    if out["tag"] == "direct-ir":
                        out["sendThrough"] = "127.0.0.6"
                    if out["tag"] == "external":
                        out["sendThrough"] = "127.0.0.4"
                spawn(
                    core, "run", "-c", "stdin:", data=c, env=dict(os.environ, XRAY_LOCATION_ASSET=str(root))
                )
        # A local TLS+WS responder emulates the private WARP-side endpoint. No WARP account.
        fixture = route.exit_config(row, ranges, [])
        entry = fixture["inbounds"][0]
        entry.update(listen="10.0.0.1", port=18443)
        entry["streamSettings"].update(
            security="tls",
            tlsSettings=dict(
                alpn=["http/1.1"],
                certificates=[
                    dict(certificateFile=str(root / "iran/domain.pem"), keyFile=str(root / "iran/domain.key"))
                ],
            ),
        )
        fixture["outbounds"][0]["streamSettings"]["sockopt"]["interface"] = "lo"
        fixture["outbounds"][0]["sendThrough"] = "127.0.0.8"
        warp = spawn(
            core, "run", "-c", "stdin:", data=fixture, env=dict(os.environ, XRAY_LOCATION_ASSET=str(root))
        )

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                data = self.client_address[0].encode() + b"/" + b"SERMAKE4" * 4096
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        server = http.server.ThreadingHTTPServer(("0.0.0.0", 31799), Handler)
        stack.callback(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        echo = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        echo.bind(("12.0.0.1", 31799))

        def respond():
            try:
                while True:
                    data, addr = echo.recvfrom(1024)
                    echo.sendto(data, addr)
            except OSError:
                return

        threading.Thread(target=respond, daemon=True).start()

        def verify_udp(n):
            with socket.create_connection(("127.0.0.1", 31700 + n), 4) as tcp, socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM
            ) as udp, tcp.makefile("rb") as stream:
                tcp.sendall(bytes.fromhex("050100"))
                assert stream.read(2) == bytes.fromhex("0500")
                tcp.sendall(bytes.fromhex("05030001") + bytes(6))
                reply = stream.read(10)
                assert reply[:4] == bytes.fromhex("05000001")
                payload = secrets.token_bytes(128)
                target = ("127.0.0.1", int.from_bytes(reply[-2:], "big"))
                udp.settimeout(4)
                udp.sendto(bytes.fromhex("000000010c000001") + (31799).to_bytes(2, "big") + payload, target)
                data, origin = udp.recvfrom(1024)
                assert origin == target and data[10:] == payload

        def xray(inbounds, outbounds):
            return spawn(
                core,
                "run",
                "-c",
                "stdin:",
                data=dict(log=dict(loglevel="none"), inbounds=inbounds, outbounds=outbounds),
            )

        for role, (cfg, call, folder, paired) in workers.items():
            for n in pn.ROLES[role]:
                (row,) = [r for r in paired if r["port"] == 31500 + n]
                (client,) = unpack(row["settings"])["clients"]
                ident = client["id"]
                (link,) = [
                    urllib.parse.urlsplit(l) for l in links if urllib.parse.urlsplit(l).port == 31500 + n
                ]
                assert link.username == ident and link.hostname == pn.address(cfg, n)
                u = dict(urllib.parse.parse_qsl(link.query))
                assert u["security"] == "tls" and u.get("sni", link.hostname) == pn.sni(cfg, n)
                ca = folder / ("ip.pem" if n == 2 else "domain.pem")
                tls = dict(
                    serverName=pn.sni(cfg, n),
                    allowInsecure=False,
                    disableSystemRoot=True,
                    certificates=[dict(usage="verify", certificateFile=str(ca))],
                )
                xray(
                    [
                        dict(
                            listen="127.0.0.1",
                            port=31700 + n,
                            protocol="socks",
                            settings=dict(auth="noauth", udp=True),
                        )
                    ],
                    [
                        dict(
                            protocol="vless",
                            settings=dict(
                                vnext=[
                                    dict(
                                        address=cfg["public"],
                                        port=31500 + n,
                                        users=[dict(id=ident, encryption="none")],
                                    )
                                ]
                            ),
                            streamSettings=dict(network="tcp", security="tls", tlsSettings=tls),
                        )
                    ],
                )

        def test(n, expect=True, dst="12.0.0.1"):
            r = sp.run(
                [
                    "curl",
                    "-q",
                    "--noproxy",
                    "",
                    "--proxy",
                    f"socks5h://127.0.0.1:{31700+n}",
                    "-fsS",
                    "--max-time",
                    "3",
                    f"http://{dst}:31799/",
                ],
                capture_output=True,
                timeout=5,
            )
            if expect:
                via = 6 if dst != "12.0.0.1" else 8 if n == 8 else 4
                pn.check(
                    r.returncode == 0 and r.stdout == f"127.0.0.{via}/".encode() + b"SERMAKE4" * 4096,
                    f"traffic failed {n}, curl {r.returncode}, bytes {len(r.stdout)}",
                )
            else:
                pn.check(not r.stdout and r.returncode != 0, "disabled client still works")

        for n in pn.NAMES:
            pn.retry(lambda: test(n), 12)
            verify_udp(n)
            print("TLS VLESS TCP / UDP", n, "passed", flush=True)
        for role, (cfg, call, folder, paired) in workers.items():
            for n in pn.ROLES[role]:
                (row,) = [r for r in paired if r["port"] == 31500 + n]
                (client,) = unpack(row["settings"])["clients"]
                url = pn.PREFIX + "clients/update/" + client["email"]

                def confirm(enabled, limit):
                    (local,) = [r for r in pn.rows(call) if r["port"] == 31500 + n]
                    (c,) = unpack(local["settings"])["clients"]
                    pn.check(
                        c["id"] == client["id"] and c["enable"] == enabled and c["limitIp"] == limit,
                        "client settings out of sync",
                    )

                master(url, "POST", {"limitIp": 2})
                pn.retry(lambda: confirm(True, 2), 18)
                master(url, "POST", {"enable": False})
                pn.retry(lambda: confirm(False, 2), 18)
                pn.retry(lambda: test(n, False), 18)
                test(next(k for k in pn.ROLES[role] if k != n))
                master(url, "POST", {"enable": True, "limitIp": 0})
                pn.retry(lambda: confirm(True, 0), 18)
                pn.retry(lambda: test(n), 18)
                print("remote client off / sibling live / on", n, "passed", flush=True)

        # A new subscriber provisioned from the central panel across both workers.
        extra = dict(
            id=pn.secret(),
            email="joint-" + secrets.token_hex(4),
            enable=True,
            limitIp=3,
            totalGB=5368709120,
            subId=secrets.token_hex(8),
        )
        ids = [r["id"] for _, _, _, rows in workers.values() for r in rows]
        master(pn.PREFIX + "clients/add", "POST", dict(client=extra, inboundIds=ids))

        def extra_present(expected):
            for _, call, _, _ in workers.values():
                for r in pn.rows(call):
                    matches = [c for c in unpack(r["settings"])["clients"] if c["email"] == extra["email"]]
                    pn.check(len(matches) == expected, "client provisioning pending")
                    if expected:
                        pn.check(all(matches[0][key] == extra[key] for key in ("id", "limitIp", "totalGB")))

        pn.retry(lambda: extra_present(1), 25)
        assert len(master(pn.PREFIX + "inbounds/allLinks")) == 8
        master(pn.PREFIX + "clients/del/" + extra["email"], "POST", {})
        pn.retry(lambda: extra_present(0), 25)
        assert len(master(pn.PREFIX + "inbounds/allLinks")) == 4
        print("Created and removed one capped subscriber on all four inbounds")
        warp.terminate()
        warp.wait(timeout=6)
        test(8, False)
        test(6)
        for dest in ("11.0.0.1", "fixture.ir"):
            for n in (6, 8):
                test(n, True, dest)
            for n in (4, 2):
                test(n, False, dest)
        print("Isolated WARP responder stopped, no fallback, IR ranges and .ir verified")
        for role, idx in assigned.items():
            cfg, _, folder, _ = workers[role]
            pn.unregister(master, csrf, role, idx, gateway, pn.descriptor(cfg, folder)["pin"])
        assert not pn.rows(master)
        master("/logout", "POST", {})
        print("Private socket proxies, authenticated master session and removal OK")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
