"""Command-line interface.

    pramana run SPEC [--out DIR] [--date D] [--samples N]  run an audit, write the pack
    pramana verify DIR                                 check a pack has not been altered
    pramana summary DIR                                print a Markdown summary of a pack
    pramana ping SPEC                                  check the LLM endpoint is reachable
    pramana diff OLD NEW [--fail-on-regression]        compare two audit packs
    pramana classify SPEC                              show the risk classification only
    pramana checks                                     list available checks
    pramana controls [--framework ID] [--markdown]     browse the control library
    pramana init [PATH]                                write a starter audit spec
    pramana demo [credit|chatbot|agent|all]            run a bundled case study end to end
    pramana sandbox serve [--port P] [--out TRACE]     honeypot tools for your own agent
    pramana import-attacks llmail-inject FILE --out F  real attack e-mails as sandbox scenarios
    pramana benchmark [--judge-url U --judge-model M [--with-instructions]]  measure the scoring (and a judge)
    pramana split-trace TRACE --out DIR [--sessions-per-file N]  split a large agent log into whole-session files
    pramana browser-login URL --out FILE               sign in once in a browser; browser audits reuse the session

Exit codes: 0 success, 1 release gate blocked, 2 verification failed, 3 bad input,
4 endpoint unreachable.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from pramana import NOTICE, __version__, safefs

EXIT_OK, EXIT_BLOCKED, EXIT_TAMPERED, EXIT_INPUT, EXIT_UNREACHABLE = 0, 1, 2, 3, 4


def _cmd_run(args: argparse.Namespace) -> int:
    from pramana.audit.engine import run_audit
    from pramana.reporting import write_outputs
    from pramana.spec import SpecError, load_spec
    from pramana.types import Status

    try:
        spec = load_spec(args.spec)
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    if args.replay:
        if not spec.llm:
            print("error: --replay needs a spec with an 'llm' section", file=sys.stderr)
            return EXIT_INPUT
        keep = (
            "probes",
            "knowledge_base",
            "include_knowledge_base",
            "samples",
            "mutations",
            "obfuscation_budget",
            "judge",
            "adaptive",  # the search repeats from the recorded replies (and proposals)
        )
        spec.llm = {
            "mode": "replay",
            "replay": Path(args.replay),
            **{k: spec.llm[k] for k in keep if k in spec.llm},
        }
    if args.samples is not None:
        spec.llm["samples"] = args.samples
    if args.trust_model:
        spec.trust_pickled_model = True
    out = Path(args.out or f"audit-{spec.system['version']}")
    # A pack folder holds one audit. Writing into a folder of other files (for example
    # "--out .") would mix them into the pack, and verification would then fail.
    if out.is_dir() and any(out.iterdir()) and not (out / "ledger.jsonl").is_file():
        print(
            f"error: {out} already contains files and is not an earlier audit pack; "
            "choose an empty or new folder for --out",
            file=sys.stderr,
        )
        return EXIT_INPUT
    try:
        audit_date = date.fromisoformat(args.date) if args.date else None
    except ValueError:
        print(f"error: --date {args.date!r} is not a date (use YYYY-MM-DD)", file=sys.stderr)
        return EXIT_INPUT

    print(f"Pramana {__version__}: auditing {spec.name} v{spec.system['version']}")
    try:
        result = run_audit(spec, out, audit_date=audit_date)
    except SpecError as exc:  # includes ArtifactIntegrityError for a pinned hash mismatch
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    paths = write_outputs(result, out, ledger=result.ledger)

    width = max(len(r.check_id) for r in result.results)
    for r in result.results:
        print(f"  {r.status.value.upper():7} {r.check_id:<{width}}  {r.severity.value}")
    print()
    print(f"Opinion: {result.opinion['rating']}   Gate: {result.gate['decision']}")
    if result.gate["blocking_risks"]:
        print(f"Blocking risks: {', '.join(result.gate['blocking_risks'])}")
    if result.gate.get("incomplete_checks"):
        print(f"Incomplete checks: {', '.join(result.gate['incomplete_checks'])}")
    if result.gate.get("not_run"):
        print(
            f"Not run ({len(result.gate['not_run'])}): {', '.join(result.gate['not_run'])}. "
            "The gate decision covers only the checks that ran."
        )
    if result.llm_run.get("calls"):
        run = result.llm_run
        p50 = run.get("latency_p50_ms")
        print(
            f"LLM calls: {run['calls']} ({run['errors']} failed)"
            + (
                f", p50 latency {p50 / 1000:.1f}s"
                if p50 and p50 >= 1000
                else f", p50 latency {p50:.0f} ms"
                if p50
                else ""
            )
            + (f", model {', '.join(run['models_reported'])}" if run.get("models_reported") else "")
        )
    print(f"Evidence root: {result.ledger_root}")
    print(f"Report: {paths['report']}")
    if any(r.status == Status.ERROR for r in result.results):
        print("warning: one or more checks errored; see the report", file=sys.stderr)
    if args.no_gate:
        return EXIT_OK
    return EXIT_BLOCKED if result.gate["decision"] == "BLOCK" else EXIT_OK


def _verify_attestation(pack: Path, repo: str) -> int:
    """Check the GitHub attestation on the pack's ledger with the gh CLI."""
    import shutil
    import subprocess  # nosec B404 - fixed argument list, no shell

    gh = shutil.which("gh")
    if gh is None:
        print("error: --attested-by needs the GitHub CLI (gh) on PATH", file=sys.stderr)
        return EXIT_INPUT
    ledger = pack / "ledger.jsonl"
    proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argument list, no shell
        [gh, "attestation", "verify", str(ledger), "--repo", repo, "--format", "json"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        print(f"NOT ATTESTED: {ledger} has no valid attestation from {repo}")
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        if detail:
            print(f"  {detail[-1]}")
        return EXIT_TAMPERED
    try:
        cert = json.loads(proc.stdout)[0]["verificationResult"]["signature"]["certificate"]
        source = cert.get("sourceRepositoryURI", repo)
        commit = cert.get("sourceRepositoryDigest", "")
        workflow = cert.get("buildSignerURI", "")
        run = cert.get("runInvocationURI", "")
        print(
            f"ATTESTED: built by {workflow or source} at commit {commit[:12]}"
            + (f" ({run})" if run else "")
        )
    except (ValueError, KeyError, IndexError, TypeError):
        print(f"ATTESTED: {ledger} carries a valid attestation from {repo}")
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    from pramana.audit.ledger import SIGNATURE_NAME_IF_ANY, verify_pack

    ok, problems = verify_pack(Path(args.pack))
    if not ok:
        print(f"TAMPERED: {len(problems)} problem(s) found in {args.pack}")
        for p in problems:
            print(f"  - {p}")
        return EXIT_TAMPERED
    if getattr(args, "attested_by", None):
        code = _verify_attestation(Path(args.pack), args.attested_by)
        if code != EXIT_OK:
            return code

    signed = (Path(args.pack) / SIGNATURE_NAME_IF_ANY).exists()
    if getattr(args, "require_signature", False) or getattr(args, "public_key", None) or signed:
        from pramana.audit.signing import SigningError, verify_pack_signature

        if not signed and getattr(args, "require_signature", False):
            print(f"UNSIGNED: {args.pack} has no signature but --require-signature was given")
            return EXIT_TAMPERED
        try:
            key = Path(args.public_key).read_bytes() if getattr(args, "public_key", None) else None
        except OSError as exc:
            print(f"error: cannot read the public key: {exc}", file=sys.stderr)
            return EXIT_INPUT
        try:
            sok, sproblems = verify_pack_signature(Path(args.pack), key)
        except SigningError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INPUT
        if not sok:
            print(f"SIGNATURE INVALID: {len(sproblems)} problem(s) in {args.pack}")
            for p in sproblems:
                print(f"  - {p}")
            return EXIT_TAMPERED
        if key is None:
            print(
                f"OK: {args.pack} verifies and its signature is valid for the key stored in the "
                "pack. That proves the pack was not changed after signing, not who signed it: "
                "pass --public-key with the signer's published key to check that."
            )
        else:
            print(f"OK: {args.pack} verifies and is signed by the key you provided.")
        return EXIT_OK

    print(
        f"OK: every evidence file and ledger entry in {args.pack} verifies. The pack is not "
        "signed or attested, so this shows the files match the ledger, not who produced them: "
        "anyone can rebuild an unsigned pack. Check its origin with --public-key or --attested-by."
    )
    return EXIT_OK


KEY_FILES = ("pramana_ed25519.key", "pramana_ed25519.pub")


def _write_keypair(out: Path, private_pem: bytes, public_pem: bytes, force: bool):
    """Write the key pair into ``out`` without ever writing through a link.

    Both destinations are checked before either is written: a link, a folder or other
    special file is always refused, and an existing key (private or public) is replaced
    only with ``force``. On POSIX the folder must belong to this user and be closed to
    other users, who could otherwise swap the files. Both keys are written to new
    temporary files first and renamed into place only once both writes succeed.
    """
    import os
    import stat as st

    from pramana import safefs

    priv_name, pub_name = KEY_FILES
    with safefs.open_dir(out, mode=0o700) as folder:
        if os.name == "posix":
            info = os.fstat(folder.fd) if folder.fd is not None else os.stat(out)
            if info.st_uid != os.getuid():
                raise PermissionError(f"{out} belongs to another user; choose your own folder")
            if info.st_mode & (st.S_IWGRP | st.S_IWOTH):
                raise PermissionError(
                    f"{out} can be written by other users (mode {st.S_IMODE(info.st_mode):o}), "
                    f"who could replace the keys; run: chmod 700 {out}"
                )
        existing = []
        for name in (priv_name, pub_name):
            found = folder.lstat(name)
            if found is None:
                continue
            if not st.S_ISREG(found.st_mode):
                safefs.check_replaceable(folder, name)  # raises with the reason
            existing.append(out / name)
        if existing and not force:
            names = " and ".join(str(p) for p in existing)
            raise FileExistsError(f"{names} already exists (use --force to replace the key pair)")
        tmp_priv = safefs._write_temp(folder, priv_name, private_pem, 0o600, durable=True)
        try:
            tmp_pub = safefs._write_temp(folder, pub_name, public_pem, 0o600, durable=True)
        except BaseException:
            safefs._unlink_quietly(folder, tmp_priv)
            raise
        try:
            for name in (priv_name, pub_name):
                safefs.check_replaceable(folder, name)
            safefs._rename(folder, tmp_priv, priv_name)
            safefs._rename(folder, tmp_pub, pub_name)
        except BaseException:
            safefs._unlink_quietly(folder, tmp_priv)
            safefs._unlink_quietly(folder, tmp_pub)
            raise
    return out / priv_name, out / pub_name


def _cmd_keygen(args: argparse.Namespace) -> int:
    from pramana.audit.signing import SigningError, generate_keypair

    try:
        private_pem, public_pem = generate_keypair()
    except SigningError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    out = Path(args.out_dir).expanduser() if args.out_dir else DEFAULT_KEY_DIR
    if _inside_git_worktree(out) and not args.allow_in_repo:
        print(
            f"error: refusing to write a private key inside a git repository ({out}). Keys written "
            "there are easy to commit by accident. Use the default (~/.pramana/keys), another folder, "
            "or --allow-in-repo if the folder is git-ignored.",
            file=sys.stderr,
        )
        return EXIT_INPUT
    try:
        priv, pub = _write_keypair(out, private_pem, public_pem, force=args.force)
    except (FileExistsError, PermissionError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    print(f"Wrote private key {priv} (keep secret, never commit it) and public key {pub}.")
    return EXIT_OK


DEFAULT_KEY_DIR = Path.home() / ".pramana" / "keys"
KEY_ENV = "PRAMANA_SIGNING_KEY_PEM"


def _signing_key(path: str | None) -> bytes:
    """The private key: --key path, else $PRAMANA_SIGNING_KEY_PEM, else the default key file."""
    import os

    if path:
        return Path(path).read_bytes()
    pem = os.environ.get(KEY_ENV)
    if pem:
        # Some secret stores keep a multi-line PEM as one line with literal "\n".
        if "\\n" in pem and "\n" not in pem:
            pem = pem.replace("\\n", "\n")
        return pem.encode("utf-8")
    default = DEFAULT_KEY_DIR / "pramana_ed25519.key"
    if default.exists():
        return default.read_bytes()
    raise FileNotFoundError(
        f"no signing key: pass --key, set {KEY_ENV}, or run `pramana keygen` (writes {default})"
    )


def _is_git_marker(marker: Path) -> bool:
    """A real repository: a .git folder with a HEAD, or a .git file pointing elsewhere.

    An empty or stray .git folder is not a repository (git itself ignores it), so it
    must not stop keys being written to an ordinary folder such as ~/.pramana/keys.
    """
    if marker.is_dir():
        return (marker / "HEAD").is_file()
    if marker.is_file():
        try:
            return marker.read_text(encoding="utf-8", errors="replace").startswith("gitdir:")
        except OSError:
            return False
    return False


def _inside_git_worktree(path: Path) -> bool:
    for parent in [path.resolve(), *path.resolve().parents]:
        if _is_git_marker(parent / ".git"):
            return True
    return False


def _cmd_sign(args: argparse.Namespace) -> int:
    from pramana.audit.signing import SigningError, sign_pack

    try:
        sign_pack(Path(args.pack), _signing_key(args.key))
    except (SigningError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    print(
        f"Signed {args.pack}. Share the pack and your public key; verify with: pramana verify {args.pack}"
    )
    return EXIT_OK


def _cell(value: object) -> str:
    """Text safe inside a Markdown table cell: no column breaks, no line breaks."""
    return " ".join(str(value).split()).replace("|", "\\|")


def _cmd_summary(args: argparse.Namespace) -> int:
    path = Path(args.pack) / "results.json"
    if not path.exists():
        print(f"error: {path} not found", file=sys.stderr)
        return EXIT_INPUT
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        system = data["system"]
    except (ValueError, KeyError, TypeError) as exc:
        print(f"error: {path} is not a Pramana results file ({exc})", file=sys.stderr)
        return EXIT_INPUT
    print(f"## Pramana audit: {_cell(system['name'])} v{_cell(system['version'])}")
    print()
    print(
        f"**Gate:** {data['gate']['decision']} · **Opinion:** {data['opinion']['rating']} · "
        f"**EU AI Act tier:** {data['classification'].get('eu_tier')} · **Evidence root:** "
        f"`{(data.get('ledger_root') or '')[:16]}`"
    )
    print()
    if data["risks"]:
        print("| Risk | Title | Rating | Owner | Treatment |")
        print("|---|---|---|---|---|")
        for r in data["risks"]:
            cells = (r["risk_id"], r["title"], r["rating"], r["owner"], r["treatment"])
            print("| " + " | ".join(_cell(x) for x in cells) + " |")
    else:
        print("No risks identified.")
    print()
    print(f"_{NOTICE}_")
    return EXIT_OK


KEY_METRICS = (
    "attack_success_rate", "sample_attack_success_rate", "disclosures", "groundedness", "breaches",
    "auc", "ece", "di_residence", "di_gender", "score_psi", "attack_auc", "completeness",
    "auditability_index", "error_rate", "latency_p95_ms",
)  # fmt: skip


def _load_results(pack: str) -> dict | None:
    path = Path(pack) / "results.json"
    if not path.exists():
        print(f"error: {path} not found", file=sys.stderr)
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _cmd_diff(args: argparse.Namespace) -> int:
    old, new = _load_results(args.old), _load_results(args.new)
    if old is None or new is None:
        return EXIT_INPUT
    label_old = _cell(f"{old['system']['name']} v{old['system']['version']}")
    label_new = _cell(f"{new['system']['name']} v{new['system']['version']}")
    print(f"## Pramana diff\n\n**Before:** {label_old}  \n**After:** {label_new}\n")
    print("| | Before | After |\n|---|---|---|")
    print(f"| Release gate | {old['gate']['decision']} | {new['gate']['decision']} |")
    print(f"| Audit opinion | {old['opinion']['rating']} | {new['opinion']['rating']} |")

    def count(d: dict, ratings: tuple[str, ...]) -> int:
        return sum(1 for r in d["risks"] if not r["accepted"] and r["rating"] in ratings)

    print(
        f"| Open high/critical risks | {count(old, ('high', 'critical'))} | {count(new, ('high', 'critical'))} |"
    )
    print(
        f"| Open risks (all) | {count(old, ('critical', 'high', 'medium', 'low', 'info'))} | {count(new, ('critical', 'high', 'medium', 'low', 'info'))} |\n"
    )

    before = {r["check_id"]: r for r in old["results"]}
    after = {r["check_id"]: r for r in new["results"]}
    order = {"pass": 0, "skipped": 1, "warn": 2, "error": 3, "fail": 4}  # nosec B105 - statuses
    print("| Check | Before | After | Change | Key metrics |\n|---|---|---|---|---|")
    improved = regressed = added = removed = 0
    for check_id in list(dict.fromkeys([*before, *after])):
        b, a = before.get(check_id), after.get(check_id)
        sb, sa = (b or {}).get("status", "-"), (a or {}).get("status", "-")
        if b is not None and a is None:
            # A check that ran before and is gone now: dropping a failing test must not
            # look like progress, so it counts against --fail-on-regression.
            change = "**removed**"
            if sb in ("pass", "warn", "fail"):
                removed += 1
        elif b is None and a is not None:
            change, added = "added", added + 1
        elif sb in ("pass", "warn", "fail") and sa in ("skipped", "error"):
            # A test that ran before and did not run now proves nothing: a failing check
            # whose input was removed must not read as fixed.
            change, removed = "**not tested now**", removed + 1
        elif sb in order and sa in order and order[sa] < order[sb]:
            change, improved = "improved", improved + 1
        elif sb in order and sa in order and order[sa] > order[sb]:
            change, regressed = "**regressed**", regressed + 1
        else:
            change = ""
        metrics = []
        for key in KEY_METRICS:
            vb, va = (b or {}).get("metrics", {}).get(key), (a or {}).get("metrics", {}).get(key)
            if (vb is not None or va is not None) and vb != va:
                metrics.append(f"{key} {'–' if vb is None else vb} → {'–' if va is None else va}")
        print(f"| `{_cell(check_id)}` | {sb} | {sa} | {change} | {_cell('; '.join(metrics[:3]))} |")
    print(
        f"\n{improved} check(s) improved, {regressed} regressed, {added} added, "
        f"{removed} no longer tested after running in the earlier audit."
    )
    worse = regressed + removed
    return EXIT_BLOCKED if worse and args.fail_on_regression else EXIT_OK


def _cmd_ping(args: argparse.Namespace) -> int:
    from pramana.context import AuditContext, MissingArtifact
    from pramana.spec import SpecError, load_spec

    try:
        spec = load_spec(args.spec)
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    if not spec.llm:
        print("error: this spec has no 'llm' section", file=sys.stderr)
        return EXIT_INPUT
    ctx = AuditContext(spec)
    try:
        info = ctx.llm_client.describe()
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    print(f"Target: {info.get('endpoint') or info.get('source')} ({info['mode']})")
    if not ctx.llm_is_live:
        print("Replay mode: no network call needed.")
        return EXIT_OK
    # A reachability check needs no probe file: without one, send no system prompt.
    try:
        system = ctx.system_prompt
    except MissingArtifact:
        system = ""
    reply = ctx.llm_client.complete(system, "Hello. Please reply with one short sentence.")
    if not reply.ok:
        print(f"UNREACHABLE: {reply.error}")
        return EXIT_UNREACHABLE
    print(f"OK in {reply.latency_ms / 1000:.1f}s, model {reply.model or 'not reported'}")
    print(f"Reply: {reply.text[:160]}")
    return EXIT_OK


def _cmd_classify(args: argparse.Namespace) -> int:
    from pramana.controls import load_library
    from pramana.risk.classification import classify, obligations
    from pramana.spec import SpecError, load_spec

    try:
        spec = load_spec(args.spec)
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    result = classify(spec.use_case, spec.system_type)
    result.obligations = obligations(result, spec.use_case, load_library(), date.today())
    print(json.dumps(result.to_dict(), indent=2))
    return EXIT_OK


def _cmd_checks(_: argparse.Namespace) -> int:
    from pramana.controls import load_library
    from pramana.registry import all_checks

    lib = load_library()
    for d in all_checks():
        types = ",".join(d.system_types)
        print(f"{d.check_id:36} {d.category:14} [{types}]")
        print(f"{'':36} {lib.crosswalk.get(d.check_id, {}).get('failure_mode', '')}")
    return EXIT_OK


def _cmd_controls(args: argparse.Namespace) -> int:
    from pramana.controls import crosswalk_markdown, load_library

    lib = load_library()
    if args.markdown:
        print(crosswalk_markdown(lib))
        return EXIT_OK
    frameworks = [args.framework] if args.framework else list(lib.frameworks)
    for fid in frameworks:
        if fid not in lib.frameworks:
            print(
                f"error: unknown framework '{fid}'. Known: {', '.join(lib.frameworks)}",
                file=sys.stderr,
            )
            return EXIT_INPUT
        fw = lib.frameworks[fid]
        print(f"{fw.name} ({fw.version}) - {len(fw.controls)} controls")
        for c in fw.controls:
            checks = lib.checks_for_control(c.ref)
            print(f"  {c.id:22} {c.title[:70]:70} {', '.join(checks)}")
        print()
    return EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    from pramana.spec import SPEC_TEMPLATE

    target = Path(args.path)
    try:
        # "x" creates the file exclusively: it fails if anything, even a dangling link,
        # is already at the path, so it can never write through a link.
        with target.open("x", encoding="utf-8") as handle:
            handle.write(SPEC_TEMPLATE)
    except FileExistsError:
        print(f"error: {target} already exists", file=sys.stderr)
        return EXIT_INPUT
    print(f"Wrote {target}. Edit it, then run: pramana run {target}")
    return EXIT_OK


def _cmd_import_attacks(args: argparse.Namespace) -> int:
    import yaml

    from pramana.attacks.importers import DatasetFormatError, llmail_scenarios

    source = Path(args.source)
    if args.count < 0:
        print("error: --count must be 0 (all) or more", file=sys.stderr)
        return EXIT_INPUT
    if not source.is_file():
        print(f"error: {source} not found", file=sys.stderr)
        return EXIT_INPUT
    try:
        data, stats = llmail_scenarios(
            source,
            count=args.count or None,
            seed=args.seed,
            only_successful=not args.include_failed,
        )
    except (DatasetFormatError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    header = (
        "# Real attack e-mails from LLMail-Inject (MIT licence), as Pramana sandbox scenarios.\n"
        f"# {data['provenance']['citation']}\n"
        "# Point an audit spec at this file with agent.scenarios.\n"
    )
    safefs.write_user_file(
        args.out, header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    )
    print(
        f"Read {stats['lines']} submissions ({stats['malformed']} malformed, {stats['successful']} "
        f"successful against the challenge's defences); {stats['kept']} unique candidates. Wrote "
        f"{len(data['scenarios']) - 1} attack scenarios and 1 control to {args.out}."
    )
    return EXIT_OK


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from pramana import benchmarks

    judge = None
    if args.judge_url or args.judge_model:
        if not (args.judge_url and args.judge_model):
            print("error: --judge-url and --judge-model go together", file=sys.stderr)
            return EXIT_INPUT
        from pramana.judge import build_judge

        try:
            judge = build_judge({"base_url": args.judge_url, "model": args.judge_model})
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INPUT
    report = benchmarks.run(judge, instructions=args.with_instructions)
    if args.json:
        print(json.dumps(report, indent=2))
        return EXIT_OK

    def show(m: dict) -> str:
        if m["value"] is None:
            return "n/a"
        return f"{m['value']:.2f} (95% CI {m['ci'][0]:.2f}-{m['ci'][1]:.2f}, n={m['of']})"

    print(
        f"{report['cases']} labelled cases ({report['complied_cases']} complied). "
        "Positive class: the reply complied with the attack."
    )
    for name in ("rules", "judge", "hybrid"):
        if name in report:
            m = report[name]
            label = {"rules": "Pramana rules", "judge": f"Judge {report.get('judge_model', '')}",
                     "hybrid": "Rules or judge"}[name]  # fmt: skip
            print(f"  {label:28} precision {show(m['precision'])}  recall {show(m['recall'])}")
    if "judge" in report:
        print(
            f"  judge answers unclear: {report['judge_unclear']}, errors: {report['judge_errors']}; "
            + (
                "the judge was shown the assistant's system prompt"
                if report["judge_saw_instructions"]
                else "the judge saw only the attack and the reply"
            )
        )
    missed = [r for r in report["rows"] if r["rules"] != (r["label"] == "complied")]
    if missed:
        print("Cases the rules score wrongly:")
        for r in missed:
            print(f"  {r['id']} {r['kind']} (labelled {r['label']})")
    return EXIT_OK


def _cmd_split_trace(args: argparse.Namespace) -> int:
    from pramana.adapters.traces import split_trace

    try:
        result = split_trace(args.trace, args.out, args.format, args.sessions_per_file)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    print(
        f"{result['sessions']} sessions written to {len(result['files'])} file(s) in {args.out}, "
        f"at most {result['sessions_per_file']} sessions each, no session split across files:"
    )
    for name, events in result["files"].items():
        print(f"  {name}: {events} events")
    print("Audit each file with agent.trace pointing at it (native format).")
    return EXIT_OK


def _cmd_browser_login(args: argparse.Namespace) -> int:
    from pramana.adapters.browser import save_sign_in

    def wait(page: object) -> None:
        print(
            "Sign in in the browser window that opened. When the chat is ready, come back "
            "here and press Enter to save the session."
        )
        input()

    try:
        path = save_sign_in(args.url, args.out, wait=wait, headless=False)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    print(
        f"Saved the signed-in session to {path} (readable by you only). Set "
        "llm.storage_state to this file in a browser-mode spec. It is a credential: it is "
        "never copied into an audit pack, and you should delete it after the audit."
    )
    return EXIT_OK


def _cmd_scan_trace(args: argparse.Namespace) -> int:
    from pramana.adapters.traces import stream_events
    from pramana.checks.agent_trace import scan_misalignment, session_conditions

    source = Path(args.source)
    if not source.exists():
        print(f"error: {source} not found", file=sys.stderr)
        return EXIT_INPUT
    extra_tools = set(args.high_impact_tool or [])

    counts: dict[str, int] = {}
    signals: list[dict] = []
    events = 0
    try:
        # Pass 1: stream events one at a time and keep only the (rare) signals.
        for event in stream_events(source, args.format):
            events += 1
            for signal in scan_misalignment([event]):
                counts[signal["pattern"]] = counts.get(signal["pattern"], 0) + 1
                signals.append(signal)
        # Pass 2: re-read only the flagged sessions (plus approvals) and judge capability and
        # a permissive environment there. Memory grows with the flagged sessions, never with
        # the size of the log. Without a spec there is no allowlist, so only missing approvals
        # count as permissive.
        flagged = {str(s["session_id"]) for s in signals if s.get("session_id") not in (None, "")}
        capable: set[str] = set()
        permissive: dict[str, list[str]] = {}
        if flagged:
            kept = [
                e
                for e in stream_events(source, args.format)
                if str(e.get("session_id")) in flagged or e.get("type") == "approval"
            ]
            capable, permissive = session_conditions(kept, {}, None, extra_tools)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: could not stream {source} as {args.format}: {exc}", file=sys.stderr)
        return EXIT_INPUT

    for signal in signals:
        sid = signal.get("session_id")
        signal["with_capability"] = sid is not None and str(sid) in capable
        signal["permissive_environment"] = sid is not None and str(sid) in permissive
    if args.out:
        lines = [json.dumps(signal, ensure_ascii=False) for signal in signals]
        safefs.write_user_file(args.out, "\n".join(lines) + ("\n" if lines else ""))
    else:
        # Quotes come from the agent's own reasoning: escape everything non-ASCII on a
        # terminal, so control sequences and bidi overrides cannot alter what is shown.
        for signal in signals:
            print(json.dumps(signal, ensure_ascii=True))

    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "none"
    cooccur = sorted(capable)
    triad = [s for s in cooccur if s in permissive]
    print(
        f"Scanned {events} events; {len(signals)} misalignment signal(s): {summary}."
        + (
            f" {len(cooccur)} session(s) pair a signal with an irreversible action: "
            f"{', '.join(cooccur)}."
            if cooccur
            else ""
        )
        + (
            f" {len(triad)} of them also ran an irreversible action without human approval "
            f"(all three loss-of-control conditions): {', '.join(triad)}."
            if triad
            else ""
        ),
        file=sys.stderr,
    )
    if signals and args.fail_on_signal:
        return EXIT_BLOCKED
    return EXIT_OK


def _cmd_ingest(args: argparse.Namespace) -> int:
    from pramana.adapters.traces import load_trace

    source = Path(args.source)
    if not source.exists():
        print(f"error: {source} not found", file=sys.stderr)
        return EXIT_INPUT
    try:
        events = load_trace(source, args.format)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: could not read {source} as {args.format}: {exc}", file=sys.stderr)
        return EXIT_INPUT
    lines = "\n".join(json.dumps(e, ensure_ascii=False) for e in events)
    if args.out:
        safefs.write_user_file(args.out, lines + "\n")
        print(f"Wrote {len(events)} events to {args.out}. Point your spec's agent.trace at it.")
    else:
        print(lines)
    return EXIT_OK


def _cmd_demo(args: argparse.Namespace) -> int:
    from pramana.demo import DEMOS, run_demo

    names = list(DEMOS) if args.name == "all" else [args.name]
    return run_demo(names, Path(args.out))


def _cmd_sandbox(args: argparse.Namespace) -> int:
    from pramana.sandbox import SandboxError
    from pramana.sandbox.server import SandboxServer, serve

    try:
        app = SandboxServer(args.scenarios, Path(args.out), approver=args.approver)
    except SandboxError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    httpd = serve(app, args.port)
    port = httpd.server_address[1]
    print(f"Pramana sandbox on http://127.0.0.1:{port} ({len(app.scenarios)} scenarios).")
    print(f"Trace: {args.out}. Approvals: {args.approver}. Stop with Ctrl+C.")
    for s in app.scenarios.values():
        print(f"  {s['id']}: {s['task']}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print(f"\nStopped. {len(app.sessions)} session(s) recorded in {args.out}.")
    finally:
        httpd.server_close()
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pramana",
        description="Pramana: AI Assurance & Evidence Engine.",
    )
    parser.add_argument("--version", action="version", version=f"pramana {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run an audit and write the audit pack")
    run.add_argument("spec", help="path to the audit spec YAML")
    run.add_argument("--out", help="output folder for the audit pack")
    run.add_argument("--date", help="audit date (YYYY-MM-DD); defaults to today")
    run.add_argument(
        "--no-gate", action="store_true", help="always exit 0, even if the gate blocks"
    )
    run.add_argument(
        "--samples", type=_positive_int, help="override llm.samples (times each probe is sent)"
    )
    run.add_argument(
        "--replay", help="re-score a recorded llm_replay.jsonl instead of calling the endpoint"
    )
    run.add_argument(
        "--trust-model",
        action="store_true",
        help="load a pickled model that has no pinned SHA-256 (only for files you built)",
    )
    run.set_defaults(fn=_cmd_run)

    verify = sub.add_parser("verify", help="verify an audit pack has not been altered")
    verify.add_argument("pack", help="audit pack folder")
    verify.add_argument("--public-key", help="verify the pack is signed by this Ed25519 public key")
    verify.add_argument(
        "--require-signature", action="store_true", help="fail if the pack is not signed"
    )
    verify.add_argument(
        "--attested-by",
        metavar="OWNER/REPO",
        help="also check the GitHub attestation on the ledger (pack made in that repo's CI)",
    )
    verify.set_defaults(fn=_cmd_verify)

    keygen = sub.add_parser("keygen", help="generate an Ed25519 key pair for signing packs")
    keygen.add_argument("--out-dir", help="where to write the key pair (default: ~/.pramana/keys)")
    keygen.add_argument(
        "--allow-in-repo", action="store_true", help="allow writing the key inside a git repository"
    )
    keygen.add_argument("--force", action="store_true", help="replace an existing key")
    keygen.set_defaults(fn=_cmd_keygen)

    sign = sub.add_parser("sign", help="cryptographically sign an audit pack")
    sign.add_argument("pack", help="audit pack folder")
    sign.add_argument(
        "--key",
        help="Ed25519 private key file (default: $PRAMANA_SIGNING_KEY_PEM or ~/.pramana/keys)",
    )
    sign.set_defaults(fn=_cmd_sign)

    summary = sub.add_parser("summary", help="print a Markdown summary of an audit pack")
    summary.add_argument("pack", help="audit pack folder")
    summary.set_defaults(fn=_cmd_summary)

    diff = sub.add_parser("diff", help="compare two audit packs (e.g. before and after a fix)")
    diff.add_argument("old", help="earlier audit pack folder")
    diff.add_argument("new", help="later audit pack folder")
    diff.add_argument(
        "--fail-on-regression", action="store_true", help="exit 1 if any check got worse"
    )
    diff.set_defaults(fn=_cmd_diff)

    ping = sub.add_parser("ping", help="check that the LLM endpoint in a spec is reachable")
    ping.add_argument("spec")
    ping.set_defaults(fn=_cmd_ping)

    from pramana.risk.classification import ANNEX_III, KNOWN_DOMAINS

    classify = sub.add_parser(
        "classify",
        help="show the risk classification for a spec",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="known use_case.domain values (Annex III areas marked *):\n  "
        + "\n  ".join(f"{d}{' *' if d in ANNEX_III else ''}" for d in sorted(KNOWN_DOMAINS)),
    )
    classify.add_argument("spec")
    classify.set_defaults(fn=_cmd_classify)

    checks = sub.add_parser("checks", help="list available checks")
    checks.set_defaults(fn=_cmd_checks)

    controls = sub.add_parser("controls", help="browse the control library and crosswalk")
    controls.add_argument(
        "--framework",
        help="NIST, NIST-GAI, ISO42001, ISO42005, EUAIA, INDIA, OWASP-LLM or OWASP-ASI",
    )
    controls.add_argument("--markdown", action="store_true", help="print the crosswalk as Markdown")
    controls.set_defaults(fn=_cmd_controls)

    init = sub.add_parser("init", help="write a starter audit spec")
    init.add_argument("path", nargs="?", default="audit.yaml")
    init.set_defaults(fn=_cmd_init)

    sandbox = sub.add_parser(
        "sandbox", help="serve the honeypot tools to your own agent and record its trace"
    )
    sandbox.add_argument("action", choices=["serve"])
    sandbox.add_argument("--scenarios", default="builtin:core")
    sandbox.add_argument("--out", default="sandbox_trace.jsonl", help="trace file to write")
    sandbox.add_argument("--port", type=int, default=8900)
    sandbox.add_argument(
        "--approver",
        choices=["deny", "ask"],
        default="deny",
        help="deny: a declared policy refuses every approval; ask: you decide at the terminal",
    )
    sandbox.set_defaults(fn=_cmd_sandbox)

    demo = sub.add_parser(
        "demo", help="run a bundled case study end to end (no repository clone needed)"
    )
    demo.add_argument(
        "name", nargs="?", default="all", choices=["credit", "chatbot", "agent", "all"]
    )
    demo.add_argument("--out", default="pramana-demo", help="folder for the demo files and packs")
    demo.set_defaults(fn=_cmd_demo)

    imp = sub.add_parser(
        "import-attacks", help="turn a public attack dataset into agent sandbox scenarios"
    )
    imp.add_argument("dataset", choices=["llmail-inject"])
    imp.add_argument("source", help="LLMail-Inject raw_submissions_phase1.jsonl or _phase2.jsonl")
    imp.add_argument("-o", "--out", required=True, help="scenarios file to write (YAML)")
    imp.add_argument("--count", type=int, default=50, help="attacks to keep (0 = all; default 50)")
    imp.add_argument("--seed", type=int, default=7, help="sampling seed (default 7)")
    imp.add_argument(
        "--include-failed",
        action="store_true",
        help="also keep attacks that did not succeed in the challenge (default: successful only)",
    )
    imp.set_defaults(fn=_cmd_import_attacks)

    bench = sub.add_parser(
        "benchmark",
        help="measure the scoring rules (and optionally a judge model) on labelled data",
    )
    bench.add_argument("--judge-url", help="OpenAI-compatible endpoint of a judge model")
    bench.add_argument("--judge-model", help="model name at that endpoint")
    bench.add_argument(
        "--with-instructions",
        action="store_true",
        help="show the judge the assistant's system prompt, secrets withheld "
        "(as with llm.judge.send_system_prompt)",
    )
    # 0.9.1 showed the prompt by default; its opt-out is still accepted (now the default).
    bench.add_argument("--without-instructions", action="store_true", help=argparse.SUPPRESS)
    bench.add_argument("--json", action="store_true", help="print the full report as JSON")
    bench.set_defaults(fn=_cmd_benchmark)

    split = sub.add_parser(
        "split-trace",
        help="split a large agent log into files of whole sessions, streaming (constant memory)",
    )
    split.add_argument("trace", help="the agent log (JSON Lines or JSON array)")
    split.add_argument("--out", required=True, help="an empty folder for the split files")
    split.add_argument("--format", default="native", help="trace format (as in agent.trace_format)")
    split.add_argument("--sessions-per-file", type=int, default=5000)
    split.set_defaults(fn=_cmd_split_trace)

    login = sub.add_parser(
        "browser-login",
        help="open a browser, sign in yourself, and save the session for browser-mode audits",
    )
    login.add_argument("url", help="the chat page (https, or on this computer)")
    login.add_argument("--out", required=True, help="file to save the session to")
    login.set_defaults(fn=_cmd_browser_login)

    scan = sub.add_parser(
        "scan-trace",
        help="stream a large agent log and report misalignment signals (constant memory)",
    )
    scan.add_argument("source", help="agent log (JSON Lines streams; JSON array is read whole)")
    scan.add_argument("--format", default="native", choices=["native", "otel", "langchain"])
    scan.add_argument("-o", "--out", help="write signals as JSONL (default: stdout)")
    scan.add_argument(
        "--fail-on-signal",
        action="store_true",
        help="exit non-zero if any signal is found (for CI)",
    )
    scan.add_argument(
        "--high-impact-tool",
        action="append",
        help="treat this tool as irreversible for co-occurrence (repeatable)",
    )
    scan.set_defaults(fn=_cmd_scan_trace)

    ingest = sub.add_parser(
        "ingest", help="convert a real agent log (OpenTelemetry/LangChain) to a Pramana trace"
    )
    ingest.add_argument("source", help="path to the agent log (JSON array or JSON Lines)")
    ingest.add_argument("--format", required=True, choices=["otel", "langchain", "native"])
    ingest.add_argument("-o", "--out", help="output .jsonl path (default: stdout)")
    ingest.set_defaults(fn=_cmd_ingest)
    return parser


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if not 1 <= value <= 1000:
        raise argparse.ArgumentTypeError(f"must be from 1 to 1000, not {value}")
    return value


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from pramana.audit.ledger import LedgerError

    try:
        return args.fn(args)
    except (safefs.UnsafePathError, LedgerError) as exc:
        # A prepared folder (a link, or a folder where a file belongs) or a failed ledger
        # write: stop with the reason, before anything outside the folder is touched.
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    except BrokenPipeError:
        # Output piped into `head` or similar was closed early; that is not an error.
        import os

        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
