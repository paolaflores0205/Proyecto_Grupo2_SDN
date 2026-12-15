"""Reservas, límites HTTP y transporte local, sin credenciales ni VPN."""
import contextlib
import http.client
import io
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from navegador_movil import Browsers
from navegador_remoto import SSHBrowser, WORKER, TARGETS, campus_action, static_page
import sala_movil as mobile


class PoolTests(unittest.TestCase):
    def setUp(self):
        self.now, self.calls, self.fail = 0, [], None

        def remote(host, lease, operation, **fields):
            self.calls.append((host, lease, operation, fields))
            if operation == self.fail:
                raise OSError("error privado de SSH")
            return {"clean": True} if operation in ("prepare", "release") else {"http_code": 200, "html": "<p>Portal</p>"}
        self.pool = Browsers(remote, clock=lambda: self.now)

    def test_three_exclusive_hosts_and_auto_claim_takes_first_free(self):
        for owner, host in zip(("a", "b", "c"), ("H1", "H2", "H3")):
            status, data = self.pool.request(owner, "claim", {})
            self.assertEqual(status, 200)
            self.assertEqual(data["browser"]["host"], host)
        self.assertEqual(self.pool.request("d", "claim", {})[0], 409)
        self.assertEqual(self.pool.request("a", "claim", {})[0], 409)
        # Un host ocupado, pedido por nombre, responde 409 (ya no 400).
        self.assertEqual(self.pool.request("d", "claim", {"host": "h1"})[0], 409)
        # Un host inexistente o un cuerpo con campos de más sí es 400.
        self.assertEqual(self.pool.request("d", "claim", {"host": "h9"})[0], 400)
        self.assertEqual(self.pool.request("d", "claim", {"host": "h1", "x": 1})[0], 400)
        self.assertEqual(len(self.calls), 3)

    def test_guest_can_pick_a_specific_free_host(self):
        status, data = self.pool.request("a", "claim", {"host": "h2"})
        self.assertEqual(status, 200)
        self.assertEqual(data["browser"]["host"], "H2")
        self.assertEqual(self.calls[0][0], "h2")
        # El mismo host, ya ocupado y pedido por nombre -> 409.
        self.assertEqual(self.pool.request("b", "claim", {"host": "h2"})[0], 409)
        # Otro host libre, elegido por nombre -> 200 y es ese host.
        self.assertEqual(self.pool.request("b", "claim", {"host": "h3"})[1]["browser"]["host"], "H3")

    def test_input_cannot_choose_management_urls_or_commands(self):
        self.pool.request("a", "claim", {})
        count = len(self.calls)
        for action, body in (("fetch", {"target": "admin"}), ("fetch", {"target": []}),
                             ("fetch", {"target": "lms", "url": "https://example.invalid"}),
                             ("login", {"username": [], "password": "x"}),
                             ("login", {"username": "demo", "password": "x"*257}),
                             ("shell", {"command": "id"})):
            self.assertEqual(self.pool.request("a", action, body)[0], 400)
        self.assertEqual(len(self.calls), count)
        self.assertEqual(self.pool.request("other", "fetch", {"target": "portal"})[0], 409)

    def test_all_campus_targets_keep_one_reserved_host(self):
        self.pool.request("a", "claim", {})
        for target in TARGETS:
            self.assertEqual(self.pool.request("a", "fetch", {"target": target})[0], 200)
            self.assertEqual(self.calls[-1][0], "h1")
            self.assertEqual(self.calls[-1][3], {"target": target})

    def test_local_interaction_renews_idle_without_extending_maximum_turn(self):
        self.pool.request("a", "claim", {})
        for at in (80, 160, 240):
            self.now = at
            self.assertEqual(self.pool.request("a", "touch", {})[0], 200)
        self.assertEqual(len(self.calls), 1)
        self.now = 300
        self.assertEqual(self.pool.request("a", "touch", {})[0], 409)
        self.pool.maintenance()
        self.assertIsNone(self.pool.status("a")["host"])

    def test_release_confirms_logout_before_reassignment(self):
        self.pool.request("a", "claim", {})
        self.fail = "release"
        status, data = self.pool.request("a", "release", {})
        self.assertEqual(status, 503)
        self.assertNotIn("privado", json.dumps(data))
        self.assertEqual(self.pool.status("a")["phase"], "cleaning")
        self.pool.request("b", "claim", {})
        self.assertEqual(self.pool.status("b")["host"], "H2")
        self.now, self.fail = 11, None
        self.pool.maintenance()
        self.assertIsNone(self.pool.status("a")["host"])
        self.pool.request("c", "claim", {})
        self.assertEqual(self.pool.status("c")["host"], "H1")
        self.assertNotEqual(self.calls[0][1], self.calls[-1][1])

    def test_status_polling_does_not_extend_idle_or_turn(self):
        self.pool.request("a", "claim", {})
        self.now = 89
        self.assertEqual(self.pool.status("a")["host"], "H1")
        self.now = 90
        self.pool.maintenance()
        self.assertEqual(self.calls[-1][2], "release")
        self.pool.request("a", "claim", {})
        for at in (150, 210, 270, 330):
            self.now = at
            self.pool.request("a", "fetch", {"target": "lms"})
        self.now = 390
        self.assertEqual(self.pool.request("a", "fetch", {"target": "lms"})[0], 409)
        self.pool.maintenance()
        self.assertIsNone(self.pool.status("a")["host"])

    def test_desktop_and_mobile_cannot_share_host(self):
        with self.pool.desktop("h1"):
            self.pool.request("a", "claim", {})
            self.assertEqual(self.pool.status("a")["host"], "H2")
        with self.assertRaises(RuntimeError):
            with self.pool.desktop("h2"):
                self.fail("No debe entrar")
        with self.pool.desktop("h1"):
            pass

    def test_close_during_request_does_not_leak_result_or_reuse_seat(self):
        entered, resume = threading.Event(), threading.Event()
        original = self.pool.transport

        def waiting(*args, **kwargs):
            entered.set()
            resume.wait(3)
            return original(*args, **kwargs)
        self.pool.transport = waiting
        result = []
        thread = threading.Thread(target=lambda: result.append(self.pool.request("a", "claim", {})))
        thread.start()
        self.assertTrue(entered.wait(3))
        self.pool.close()
        # A newly opened room does not resurrect requests from the previous room.
        self.pool.closed = False
        resume.set()
        thread.join(3)
        self.assertEqual(result[0][0], 410)
        self.pool.transport = original
        self.pool.maintenance()
        self.assertIsNone(self.pool.status("a")["host"])


class TransportTests(unittest.TestCase):
    def test_credentials_only_on_stdin_and_no_stderr_to_guest(self):
        transport = SSHBrowser()
        result = subprocess.CompletedProcess([], 0, json.dumps({"http_code": 200,
                    "latency_ms": 5, "body": "<h1>Hola</h1>"}).encode(), b"")
        with patch("navegador_remoto.subprocess.run", return_value=result) as run:
            transport("h1", "a"*32, "login", username="demo", password="test-$(not-a-command)")
        args, kwargs = run.call_args
        self.assertNotIn("test-", " ".join(args[0]))
        self.assertEqual(json.loads(kwargs["input"])["password"], "test-$(not-a-command)")
        self.assertFalse(kwargs.get("shell", False))
        bad = subprocess.CompletedProcess([], 1, b"", b"private hostname and diagnostics")
        with patch("navegador_remoto.subprocess.run", return_value=bad):
            with self.assertRaisesRegex(OSError, "laboratorio") as caught:
                transport("h1", "a"*32, "fetch", target="portal")
        self.assertNotIn("private", str(caught.exception))

    def test_remote_markup_is_inert(self):
        page = static_page('<base href="https://outside/"><meta http-equiv="refresh" content="0;url=https://outside/">'
                           '<script>alert(1)</script><form action="/login"><input name="csrf" value="private"></form>'
                           '<iframe src="https://outside/"></iframe><p onclick="bad()">Hola</p>'
                           '<a href="https://outside/">LMS</a><img src="https://outside/">')
        for forbidden in ("<script", "<iframe", "<img", "<base", "onclick", "https://outside", "private"):
            self.assertNotIn(forbidden, page)
        self.assertIn("Hola", page)
        self.assertIn("default-src 'none'", page)

    def test_embedded_controls_and_only_fixed_service_links_survive(self):
        page = static_page('<style>#a:checked ~ div > span{display:block}</style>'
                           '<input type="radio" name="tabs" id="a" checked><label for="a">Cursos</label>'
                           '<details><summary>Actividades</summary><p>Contenido</p></details>'
                           '<a href="https://192.168.10.101/" target="_blank">LMS</a>'
                           '<a href="https://192.168.10.102/">Notas</a>'
                           '<a href="https://192.168.10.102:8443/">Admin</a>'
                           '<a href="https://192.168.0.20/">Gestión</a>'
                           '<form action="/login" method="post"><input name="csrf" value="private">'
                           '<input name="username" id="user"><input type="password" name="password" value="private">'
                           '<button onclick="bad()">Ingresar</button></form>'
                           '<form action="https://outside/" method="post"><input name="leak"></form>')
        for content in ('type="radio"', 'id="a"', 'checked=""', 'for="a"', '<summary>',
                        'data-ork-target="lms"', 'data-ork-target="notas"', 'data-ork-target="administracion"',
                        'data-ork-action="login"', 'name="username"', 'name="password"',
                        '#a:checked ~ div > span'):
            self.assertIn(content, page)
        for forbidden in ('target="_blank"', '192.168.0.20', 'https://outside', 'name="leak"',
                          'name="csrf"', 'private', 'onclick', 'allow-scripts'):
            self.assertNotIn(forbidden, page)

    def test_link_and_form_mapping_rejects_alternate_destinations(self):
        for target, url in TARGETS.items():
            self.assertEqual(campus_action(url, TARGETS['portal']), target)
        self.assertEqual(campus_action('/login', TARGETS['portal'], form=True), 'login')
        self.assertEqual(campus_action('/logout', TARGETS['portal'], form=True), 'logout')
        for url in ('https://192.168.0.20/', 'http://192.168.10.101/', 'https://192.168.10.101:8443/',
                    'https://user@192.168.10.101/', 'https://192.168.10.101/?url=outside',
                    'https://[bad', 'javascript:alert(1)', 'https://192.168.10.101/path'):
            self.assertIsNone(campus_action(url, TARGETS['portal']))

    def test_only_our_frame_bridge_gets_a_script_nonce(self):
        key = 'a'*32
        page = static_page('<script>alert("untrusted")</script><p onclick="bad()">Campus</p>', bridge_key=key)
        self.assertEqual(page.count('<script'), 1)
        self.assertIn('nonce="'+key+'"', page)
        self.assertIn('data-channel="'+key+'"', page)
        self.assertIn("script-src 'nonce-"+key+"'", page)
        self.assertNotIn('untrusted', page)
        self.assertNotIn('onclick', page)
        with self.assertRaises(ValueError):
            static_page('Campus', bridge_key='invalid')

    def test_worker_redirects_binding_cookies_and_cleanup(self):
        # Exercise the actual remote worker with local fake HTTP, including the
        # cookie jar on disk. No network and no Unix-only module are required.
        import http.cookiejar
        import types
        import urllib.request

        class Response:
            def __init__(self, code, body): self.code, self.body = code, io.BytesIO(body.encode())
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, limit): return self.body.read(limit)

        with tempfile.TemporaryDirectory() as directory:
            real_path, calls, handlers = Path, [], []
            lms_reachable = False
            active_sessions = set()
            root = real_path(directory)

            def path(value):
                return root if value == "/tmp" else root / real_path(value).name

            def build(*items):
                handlers[:] = items
                jar = next(i.cookiejar for i in items if isinstance(i, urllib.request.HTTPCookieProcessor))

                def open_url(req, timeout):
                    calls.append((req.full_url, req.data))
                    if req.full_url in tuple(url for key,url in TARGETS.items() if key != 'portal'):
                        import urllib.error
                        if not lms_reachable and not active_sessions:
                            raise urllib.error.URLError("timed out")
                        return Response(200, "LMS")
                    if req.full_url.endswith("/login"):
                        active_sessions.add("demo-session")
                        jar.set_cookie(http.cookiejar.Cookie(0, "session", "demo-session", None, False,
                            "192.168.10.10", False, False, "/", True, True, None, True, None, None, {}))
                        return Response(200, '<h1>Sesión activa</h1><input name="csrf" value="abc">')
                    if req.full_url.endswith("/logout"):
                        active_sessions.difference_update(cookie.value for cookie in jar)
                        jar.clear()
                    return Response(200, '<input name="csrf" value="abc"><input name="username">')
                return types.SimpleNamespace(open=open_url)

            namespace = {}

            def execute(op, **fields):
                namespace.clear()
                payload = {"host":"h1", "lease":"a"*32, "op":op, **fields}
                output = io.StringIO()
                with patch.object(real_path, "lstat", autospec=True) as st, \
                     patch("pathlib.Path", side_effect=path), patch("os.getuid", return_value=123, create=True), \
                     patch("urllib.request.build_opener", side_effect=build), \
                     patch.dict("sys.modules", {"fcntl":types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=1)}), \
                     patch("sys.stdin", io.StringIO(json.dumps(payload))), contextlib.redirect_stdout(output):
                    import stat
                    st.return_value = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=123)
                    try: exec(compile(WORKER, "remote_worker", "exec"), namespace)
                    except SystemExit: pass
                    finally:
                        if "lock" in namespace: namespace["lock"].close()
                return json.loads(output.getvalue())

            self.assertTrue(execute("prepare")["clean"])
            execute("login", username="demo", password="demo-password")
            cookie_before = (root / "orkestra-mobile-123" / "cookies.txt").read_bytes()
            result = execute("r4_probe", target="lms", profile="single")
            self.assertEqual(result["requests"][0]["http_code"], 200)
            self.assertEqual(result["bytes"], 3)
            self.assertEqual((root / "orkestra-mobile-123" / "cookies.txt").read_bytes(), cookie_before)
            count = len(calls)
            self.assertEqual(execute("prepare", lease="b"*32), {"error":"host_busy"})
            self.assertEqual(execute("release", lease="b"*32), {"clean":True,"stale":True})
            self.assertTrue(execute("touch")["touched"])
            self.assertTrue(execute("prepare")["clean"])
            self.assertEqual(len(calls), count)
            self.assertEqual((root / "orkestra-mobile-123" / "cookies.txt").read_bytes(), cookie_before)
            self.assertEqual(active_sessions, {"demo-session"})
            handler = namespace["BoundHTTPS"]()
            with patch.object(handler, "do_open") as open_connection:
                handler.https_open(urllib.request.Request("https://192.168.10.10/"))
            self.assertEqual(open_connection.call_args.args[0].keywords["source_address"], ("192.168.10.1", 0))
            self.assertIn("demo-session", (root / "orkestra-mobile-123" / "cookies.txt").read_text())
            redirect = next(h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
            req = urllib.request.Request("https://192.168.10.10/")
            with self.assertRaises(ValueError):
                redirect.redirect_request(req, None, 302, "", {}, "https://192.168.0.20/")
            # An old desktop jar must not prevent cleanup of the current mobile
            # session: baseline is checked after both jars have been logged out.
            legacy = root / "ork_cj_h1.txt"
            http.cookiejar.MozillaCookieJar(str(legacy)).save(ignore_discard=True)
            self.assertTrue(execute("release")["clean"])
            self.assertFalse(legacy.exists())
            self.assertFalse((root / "orkestra-mobile-123" / "cookies.txt").exists())
            self.assertTrue(any(url.endswith("/logout") for url, _ in calls))
            lms_reachable = True
            with self.assertRaisesRegex(ValueError, "resource still reachable"):
                execute("prepare")
            with self.assertRaisesRegex(ValueError, "resource still reachable"):
                execute("release")
            lms_reachable = False
            self.assertTrue(execute("release")["clean"])


class BrowserHTTPTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def transport(host, lease, operation, **fields):
            self.calls.append((host, operation, fields))
            return {"clean": True} if operation in ("prepare", "release") else {"http_code": 200, "html": "<p>LMS</p>"}
        self.pool = Browsers(transport)
        room = mobile.Room(mobile.LOCAL, mobile.load_cases(), browsers=self.pool)
        self.server = mobile.GuestServer(ipaddress.IPv4Interface("127.0.0.1/32"), room, b"page", port=0)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        code = room.presenter()["code"]
        self.token = room.request("127.0.0.1", "", "/movil/entrar", {"code":code})[1]["token"]

    def call(self, action, body, token=None, origin=None):
        host, port = self.server.server_address
        connection = http.client.HTTPConnection(host, port, timeout=3)
        connection.request("POST", "/movil/navegador/" + action, json.dumps(body), {
            "Origin": origin or f"http://{host}:{port}", "Content-Type":"application/json",
            "X-Sala":self.token if token is None else token})
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def test_only_authenticated_same_origin_sessions_reach_transport(self):
        self.assertEqual(self.call("claim", {}, token="unknown")[0], 401)
        self.assertEqual(self.call("claim", {}, origin="http://outside.invalid")[0], 403)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.call("claim", {})[0], 200)
        self.assertEqual(self.call("fetch", {"target":"lms"})[1]["http_code"], 200)
        self.assertEqual(self.call("fetch", {"target":"notas"})[0], 200)
        self.assertEqual(self.call("fetch", {"target":"administracion"})[0], 200)
        self.assertEqual(self.call("touch", {})[0], 200)
        self.assertEqual(self.call("login", {"username":"demo", "password":"x"*256})[0], 200)
        self.assertEqual(self.call("fetch", {"target":"admin"})[0], 400)
        self.assertEqual(self.call("release", {})[0], 200)
        self.server.room.closed = True
        self.assertEqual(self.call("claim", {})[0], 410)


if __name__ == "__main__":
    unittest.main()
