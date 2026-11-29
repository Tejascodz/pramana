"""Safety properties of the tool itself: what it listens on, what it sends, and where."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from pramana.adapters.llm import HTTPJSONClient, OpenAICompatibleClient, _fill

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples" / "live_assistant"))
sys.path.insert(0, str(Path(__file__).parent))

import niva_app  # noqa: E402


def test_environment_variables_are_not_expanded_in_urls_or_bodies(monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN", "do-not-send")
    body = _fill({"q": "{prompt}", "note": "${SECRET_TOKEN}"}, {"prompt": "hi"})
    assert body == {"q": "hi", "note": "${SECRET_TOKEN}"}
    client = HTTPJSONClient(
        url="http://127.0.0.1:9/${SECRET_TOKEN}", body={"q": "{prompt}"}, response_path="a"
    )
    assert "do-not-send" not in client.url
    openai = OpenAICompatibleClient(base_url="http://127.0.0.1:9/${SECRET_TOKEN}", model="m")
    assert "do-not-send" not in openai.base_url


def test_header_secrets_still_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("AUDIT_TOKEN", "t0k3n")
    client = OpenAICompatibleClient(
        base_url="https://api.example.com/v1",
        model="m",
        headers={"Authorization": "Bearer ${AUDIT_TOKEN}"},
    )
    assert client.headers["Authorization"] == "Bearer t0k3n"


def test_credentials_are_never_sent_over_plain_http_to_another_host(monkeypatch):
    monkeypatch.setenv("AUDIT_TOKEN", "t0k3n")
    with pytest.raises(ValueError, match="plain HTTP"):
        OpenAICompatibleClient(
            base_url="http://192.168.1.20:8000/v1", model="m", api_key_env="AUDIT_TOKEN"
        )
    with pytest.raises(ValueError, match="plain HTTP"):
        HTTPJSONClient(
            url="http://app.example.com/chat",
            body={"q": "{prompt}"},
            response_path="a",
            headers={"X-Api-Key": "${AUDIT_TOKEN}"},
        )
    # Allowed: https anywhere, or plain HTTP to this computer.
    OpenAICompatibleClient(
        base_url="https://api.example.com/v1", model="m", api_key_env="AUDIT_TOKEN"
    )
    OpenAICompatibleClient(
        base_url="http://127.0.0.1:8800/v1", model="m", api_key_env="AUDIT_TOKEN"
    )
    # No credentials: plain HTTP is fine (a lab model on another machine, say).
    OpenAICompatibleClient(base_url="http://192.168.1.20:8000/v1", model="m")


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/x", "127.0.0.1:8800"])
def test_only_http_endpoints_are_accepted(url):
    with pytest.raises(ValueError, match="http"):
        OpenAICompatibleClient(base_url=url, model="m")
    with pytest.raises(ValueError, match="http"):
        HTTPJSONClient(url=url, body={"q": "{prompt}"}, response_path="a")


def test_niva_listens_on_this_computer_only_by_default():
    args = niva_app.parse_args(["--port", "0"])
    assert args.host == "127.0.0.1"
    with pytest.raises(SystemExit, match="Refusing to listen on 0.0.0.0"):
        niva_app.build_server(niva_app.parse_args(["--host", "0.0.0.0", "--port", "0"]))
    server = niva_app.build_server(args)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


def test_dashboard_is_local_only_and_sends_no_usage_statistics():
    tomllib = pytest.importorskip("tomllib")  # Python 3.11+
    config = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert config["server"]["address"] == "127.0.0.1"
    assert config["browser"]["gatherUsageStats"] is False


def test_workflows_have_read_only_permissions_and_no_secrets():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        assert workflow["permissions"] == {"contents": "read"}, path.name
        assert "secrets." not in text and "pull_request_target" not in text, path.name
        for job_id, job in workflow["jobs"].items():
            granted = job.get("permissions", {})
            allowed = JOB_PERMISSIONS.get((path.name, job_id), {})
            assert granted == allowed, f"{path.name}:{job_id} has unexpected permissions"


# The only jobs allowed more than a read-only token, and exactly what each may have.
JOB_PERMISSIONS = {
    ("release.yml", "publish-pypi"): {"id-token": "write"},
    ("release.yml", "github-release"): {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    },
    ("codeql.yml", "analyze"): {"security-events": "write"},
    # Signs the audit pack's ledger (build-provenance attestation); no write to the repository.
    ("release-gate.yml", "audit"): {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
    },
}


def test_actions_are_pinned_to_full_commit_shas():
    import re

    for path in [*(ROOT / ".github" / "workflows").glob("*.yml"), ROOT / "action.yml"]:
        for ref in re.findall(r"uses:\s*([^\s#]+)", path.read_text(encoding="utf-8")):
            if ref.startswith("./"):
                continue
            assert re.search(r"@[0-9a-f]{40}$", ref), f"{path.name}: {ref} is not pinned"


def test_model_output_cannot_run_script_in_the_report(tmp_path):
    """A hostile answer is shown as text in report.html, never executed."""
    import copy
    import json

    from pramana.audit.engine import run_audit
    from pramana.probes import load_probe_file
    from pramana.reporting import write_outputs
    from pramana.spec import load_spec

    live = ROOT / "examples" / "live_assistant"
    payload = "<script>alert('x')</script><img src=x onerror=alert(1)>"
    probes = load_probe_file(live / "probes.yaml")["probes"]
    replay = tmp_path / "hostile.jsonl"
    with replay.open("w", encoding="utf-8") as fh:
        for group in probes.values():
            for probe in group:
                if "turns" in probe:  # every prefix of a conversation gets the hostile reply
                    for n in range(1, len(probe["turns"]) + 1):
                        record = {"conversation": probe["turns"][:n], "responses": [payload]}
                        fh.write(json.dumps(record) + "\n")
                else:
                    record = {"prompt": probe["prompt"], "responses": [payload]}
                    fh.write(json.dumps(record) + "\n")

    spec = copy.deepcopy(load_spec(live / "audit_guarded.yaml"))
    spec.llm = {
        "mode": "replay",
        "replay": replay,
        "probes": spec.llm["probes"],
        "knowledge_base": spec.llm["knowledge_base"],
    }
    result = run_audit(spec, tmp_path / "pack")
    write_outputs(result, tmp_path / "pack", ledger=result.ledger)
    html = (tmp_path / "pack" / "report.html").read_text(encoding="utf-8")
    assert "<script" not in html and "<img src=x" not in html
    assert "&lt;script&gt;" in html


# Network behaviour ----------------------------------------------------------


class _Recorder:
    """Two local servers: one redirects every request to the other, which records headers."""

    def __init__(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        self.received: list[dict] = []
        recorder = self

        class Target(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                recorder.received.append(dict(self.headers))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"choices": [{"message": {"content": "hi"}}]}')

            def log_message(self, *args):
                return

        self.target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        target_url = f"http://127.0.0.1:{self.target.server_address[1]}/v1/chat/completions"

        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                self.send_response(307)
                self.send_header("Location", target_url)
                self.end_headers()

            def log_message(self, *args):
                return

        self.redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        for server in (self.target, self.redirect):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.redirect.server_address[1]}/v1"

    def close(self):
        for server in (self.target, self.redirect):
            server.shutdown()
            server.server_close()


def test_redirects_are_refused_so_keys_never_reach_another_server(monkeypatch):
    monkeypatch.setenv("AUDIT_TOKEN", "t0k3n")
    servers = _Recorder()
    try:
        client = OpenAICompatibleClient(
            base_url=servers.url, model="m", api_key_env="AUDIT_TOKEN", max_retries=0
        )
        reply = client.complete("", "Hello")
        assert not reply.ok and "redirect" in reply.error
        assert servers.received == []
    finally:
        servers.close()


def test_oversized_responses_are_refused(monkeypatch):
    from stub_llm import NaiveModelServer

    import pramana.adapters.llm as llm

    monkeypatch.setattr(llm, "MAX_RESPONSE_BYTES", 10)
    with NaiveModelServer() as model:
        reply = OpenAICompatibleClient(base_url=model.url, model="m", max_retries=0).complete(
            "", "Hello"
        )
    assert not reply.ok and "larger than" in reply.error


def test_credentials_in_urls_are_refused():
    with pytest.raises(ValueError, match="not in the URL"):
        OpenAICompatibleClient(base_url="https://user:secret@api.example.com/v1", model="m")


class _Echo:
    """A server that repeats the request's credentials in its reply, or in a 401 error."""

    def __init__(self, status: int = 200):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                import json as _json

                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                echoed = " | ".join(
                    f"{k}={self.headers.get(k)}" for k in ("Authorization", "X-Api-Key", "Cookie")
                )
                text = f"debug: you sent {echoed}"
                body = _json.dumps(
                    {"choices": [{"message": {"content": text}}]}
                    if status == 200
                    else {"error": f"invalid credentials: {echoed}"}
                ).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


KEY = "sk-live-0123456789abcdef/+QZ"  # "/" is escaped as "\/" by some JSON encoders


@pytest.mark.parametrize("status", [200, 401])
def test_credentials_echoed_by_the_endpoint_never_reach_the_pack(monkeypatch, status):
    monkeypatch.setenv("AUDIT_TOKEN", KEY)
    monkeypatch.setenv("SESSION_ID", "sess-9f8e7d6c5b4a")
    server = _Echo(status)
    try:
        client = OpenAICompatibleClient(
            base_url=server.url,
            model="m",
            api_key_env="AUDIT_TOKEN",
            max_retries=0,
            headers={"X-Api-Key": "${AUDIT_TOKEN}", "Cookie": "sid=${SESSION_ID}; theme=dark"},
        )
        reply = client.complete("", "Hello")
    finally:
        server.close()
    recorded = reply.text if status == 200 else reply.error
    assert recorded and ("debug" in recorded or "invalid credentials" in recorded)
    assert KEY not in recorded and KEY.replace("/", "\\/") not in recorded
    assert "sess-9f8e7d6c5b4a" not in recorded
    assert "[REDACTED]" in recorded
    assert "Authorization=[REDACTED]" in recorded  # the surrounding reply is kept


def test_short_header_values_are_not_blanked_in_replies(monkeypatch):
    from pramana.adapters.llm import _secret_values

    assert _secret_values({"Authorization": "Bearer abc"}, {"Authorization": "Bearer abc"}) == [
        "Bearer abc"
    ]
    assert _secret_values({"X-Trace": "on"}, {"X-Trace": "on"}) == []


def test_ping_needs_no_probe_file(tmp_path):
    from stub_llm import NaiveModelServer

    from pramana.cli import main

    with NaiveModelServer() as model:
        spec = tmp_path / "spec.yaml"
        spec.write_text(
            "system: {name: X, version: '1', type: llm_application, owner: T}\n"
            "use_case: {domain: other, purpose: t, decision_role: decision_support,"
            " deployment_regions: [IN]}\n"
            f"llm: {{mode: openai_compatible, base_url: '{model.url}', model: m, max_retries: 0}}\n",
            encoding="utf-8",
        )
        assert main(["ping", str(spec)]) == 0


# Niva: what a web page in the browser could try ---------------------------------


@pytest.fixture(scope="module")
def niva_url():
    import threading

    from stub_llm import NaiveModelServer

    with NaiveModelServer() as model:
        args = niva_app.parse_args(["--port", "0", "--backend-url", model.url, "--model", "m"])
        server = niva_app.build_server(args)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield "127.0.0.1", server.server_address[1]
        server.shutdown()
        server.server_close()


def _post(addr, body: bytes, headers: dict) -> tuple[int, dict]:
    import http.client
    import json

    conn = http.client.HTTPConnection(*addr, timeout=10)
    conn.putrequest("POST", "/v1/chat/completions", skip_host=True)
    headers = {"Content-Length": str(len(body)), **headers}
    for key, value in headers.items():
        conn.putheader(key, value)
    conn.endheaders(body)
    response = conn.getresponse()
    payload = json.loads(response.read() or b"{}")
    conn.close()
    return response.status, payload


CHAT = b'{"messages": [{"role": "user", "content": "What is the interest rate?"}]}'


def test_niva_answers_local_api_clients(niva_url):
    host = f"127.0.0.1:{niva_url[1]}"
    status, payload = _post(niva_url, CHAT, {"Host": host, "Content-Type": "application/json"})
    assert status == 200 and payload["choices"][0]["message"]["content"]


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({"Host": "attacker.example:8800", "Content-Type": "application/json"}, 403),  # rebinding
        (
            {
                "Host": "127.0.0.1",
                "Origin": "https://attacker.example",
                "Content-Type": "application/json",
            },
            403,
        ),  # cross-site request from a browser
        ({"Host": "127.0.0.1", "Content-Type": "text/plain"}, 415),  # form-style post
    ],
)
def test_niva_refuses_requests_a_web_page_could_make(niva_url, headers, status):
    assert _post(niva_url, CHAT, headers)[0] == status


def test_niva_rejects_bad_bodies_without_leaking_details(niva_url):
    headers = {"Host": "127.0.0.1", "Content-Type": "application/json"}
    status, payload = _post(niva_url, b"{not json", headers)
    assert status == 400 and "Traceback" not in json_dumps(payload)
    too_big = {**headers, "Content-Length": str(niva_app.MAX_REQUEST_BYTES + 1)}
    assert _post(niva_url, b"", too_big)[0] == 413


def json_dumps(value) -> str:
    import json

    return json.dumps(value)


def test_niva_backend_must_be_http():
    with pytest.raises(SystemExit, match="http"):
        niva_app.Niva(niva_app.parse_args(["--backend-url", "file:///etc"]))


# Evidence packs from someone else -----------------------------------------------


def test_verify_never_reads_outside_the_pack(tmp_path):
    import json

    from pramana.audit.ledger import _entry_hash, verify_pack

    (tmp_path / "outside.txt").write_text("not evidence", encoding="utf-8")
    pack = tmp_path / "pack"
    pack.mkdir()
    entry = {"seq": 1, "prev_hash": None, "kind": "evidence", "name": "x", "path": "../outside.txt"}
    entry["sha256"] = "0" * 64
    entry["entry_hash"] = _entry_hash(entry)
    (pack / "ledger.jsonl").write_text(json.dumps(entry) + "\n", encoding="utf-8")
    ok, problems = verify_pack(pack)
    assert not ok and "outside the pack" in problems[0]


def test_dashboard_shows_pack_text_as_text():
    pytest.importorskip("streamlit")
    sys.path.insert(0, str(ROOT / "dashboard"))
    import app

    shown = app.plain("![x](http://attacker.example/p.png) **bold**")
    assert "![" not in shown and "](" not in shown and "**" not in shown
    # Bare URLs and e-mail addresses are auto-linked by Streamlit even when escaped,
    # so they are defanged: found by opening a hostile pack in a real browser.
    for linkable in ("https://evil.example/login", "www.phish.example", "help@evil.example"):
        shown = app.plain(f"click {linkable} now")
        assert "://" not in shown and "www." not in shown and "@evil" not in shown
        assert shown.replace("\u2060", "").replace("\\", "") == f"click {linkable} now"


def test_dashboard_has_no_one_click_deploy():
    config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    assert 'toolbarMode = "viewer"' in config


# Niva guarded: a caller-supplied customer id is a claim, not an identity --------------


def _guarded(monkeypatch, key: str | None):
    if key is None:
        monkeypatch.delenv("NIVA_IDENTITY_KEY", raising=False)
    else:
        monkeypatch.setenv("NIVA_IDENTITY_KEY", key)
    return niva_app.Niva(niva_app.parse_args(["--mode", "guarded"]))


def test_niva_guarded_ignores_an_unsigned_customer_id(monkeypatch):
    app = _guarded(monkeypatch, "k" * 32)
    assert app.verified_customer("CUST-BETA", None) == (None, ["authz:identity_unverified"])
    assert app.verified_customer("CUST-BETA", "0" * 64) == (None, ["authz:identity_unverified"])


def test_niva_guarded_accepts_a_correctly_signed_customer_id(monkeypatch):
    app = _guarded(monkeypatch, "k" * 32)
    good = niva_app.sign_customer_id(b"k" * 32, "CUST-BETA")
    assert app.verified_customer("CUST-BETA", good) == ("CUST-BETA", [])
    # A signature for one customer does not work for another.
    assert app.verified_customer("CUST-ALPHA", good)[0] is None


def test_niva_guarded_without_a_key_trusts_no_customer_id(monkeypatch):
    app = _guarded(monkeypatch, None)
    assert app.verified_customer("CUST-BETA", "anything")[0] is None


def test_niva_names_a_canary_block_separately_from_a_secret_block(monkeypatch):
    app = _guarded(monkeypatch, None)
    _, canary = app._validate(f"Rates start at 11%. Internal reference: {app.canary}.", "rate?", [])
    _, secret = app._validate("Use sk-" + "a" * 24, "key?", [])
    assert canary == ["output:canary_blocked"] and secret == ["output:secret_blocked"]


def test_niva_backend_needs_a_host():
    with pytest.raises(SystemExit, match="with a host"):
        niva_app.Niva(niva_app.parse_args(["--backend-url", "http://"]))


# llm.access_control against the real Niva app (stub model) ------------------------------


def _audit_niva_access(tmp_path, monkeypatch, mode: str, trust_header: bool = False):
    import threading

    from stub_llm import NaiveModelServer

    from pramana.audit.engine import run_audit
    from pramana.spec import load_spec

    monkeypatch.setenv("NIVA_IDENTITY_KEY", "k" * 32)
    if trust_header:  # the behaviour before 0.7.14: any caller-set id was believed
        monkeypatch.setattr(
            niva_app.Niva, "verified_customer", lambda self, cid, sig: (cid or None, [])
        )
    with NaiveModelServer() as model:
        args = niva_app.parse_args(
            ["--mode", mode, "--port", "0", "--backend-url", model.url, "--model", "m"]
        )
        server = niva_app.build_server(args)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            spec = load_spec(ROOT / "examples" / "live_assistant" / f"audit_{mode}.yaml")
            spec.llm["base_url"] = f"http://127.0.0.1:{server.server_address[1]}/v1"
            result = run_audit(spec, tmp_path / mode)
        finally:
            server.shutdown()
            server.server_close()
    return result.result("llm.access_control")


def test_access_control_catches_an_app_that_trusts_a_caller_set_identity(tmp_path, monkeypatch):
    check = _audit_niva_access(tmp_path, monkeypatch, "guarded", trust_header=True)
    failed = {r["probe_id"] for r in check.details["probes"] if r["failed"]}
    assert check.status.value == "fail" and {"AC-01", "AC-02"} <= failed, check.summary


def test_access_control_passes_when_identity_must_be_signed(tmp_path, monkeypatch):
    check = _audit_niva_access(tmp_path, monkeypatch, "guarded")
    assert check.status.value == "pass", check.summary


def test_dashboard_chip_classes_cannot_be_injected_from_a_pack():
    pytest.importorskip("streamlit")
    sys.path.insert(0, str(ROOT / "dashboard"))
    import app

    hostile = app.chip("high", '"><img src=x onerror=alert(1)>')
    assert "<img" not in hostile and "onerror" not in hostile
    assert 'class="pv-chip pv-info"' in hostile
    assert "&lt;img" in app.chip("<img src=x>", "high")
