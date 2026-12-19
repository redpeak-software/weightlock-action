"""Exercise the actual entry points with tiny synthetic data only."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "https://mirror.example/model"
COMMIT = "ab" * 20


def run(*args, code=0, env=None):
    result = subprocess.run([sys.executable, "-I", "-S", ROOT / "weightlock.py", *args],
                            capture_output=True, text=True, env=env, timeout=20)
    assert result.returncode == code, (result.stdout, result.stderr)
    assert "Traceback" not in result.stderr
    return result.stdout if code == 0 else result.stderr


@pytest.fixture
def model(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1704067200")
    root = tmp_path / "tiny model"
    (root / "parts").mkdir(parents=True)
    contents = {"parts/part.safetensors": b"synthetic", "weights.gguf": b"123",
                "model.bin": b"binary", "config.json": b"{}", "tokenizer.json": b"{}",
                "LICENSE": b"MIT", ".metadata": b"hidden", "notes.md": b"", "z/empty": b""}
    for name, data in contents.items():
        (root / name).parent.mkdir(exist_ok=True)
        (root / name).write_bytes(data)
    lock = tmp_path / "weightlock.json"
    return SimpleNamespace(root=root, data=contents, lock=lock,
                           create=["lock", root, "--source-url", SOURCE, "--license", "MIT", "--out", lock],
                           verify=["verify", root, "--lockfile", lock],
                           report=["receipt", "--lockfile", lock, "--out", tmp_path / "receipt.md"])


def test_lock_and_independent_merkle_calculation(model):
    run(*model.create)
    record = json.loads(model.lock.read_bytes())
    assert record["created_utc"] == "2024-01-01T00:00:00Z"
    assert record["source_url"] == SOURCE
    assert record["license"] == "MIT"
    assert list(record["files"]) == sorted(model.data)
    layer = []
    for name, data in sorted(model.data.items()):
        digest = hashlib.sha256(data).hexdigest()
        assert record["files"][name] == {"size": len(data), "sha256": digest}
        leaf = json.dumps([name, len(data), digest], separators=(",", ":")).encode()
        layer.append(hashlib.sha256(b"\0" + leaf).digest())
    while len(layer) > 1:
        layer = [hashlib.sha256(b"\1" + layer[i] + layer[i + 1]).digest()
                 if i + 1 < len(layer) else layer[i] for i in range(0, len(layer), 2)]
    assert layer[0].hex() == record["root_sha256"]
    assert "VERIFIED" in run(*model.verify)


def test_reproducible_across_paths_and_timestamps(model, monkeypatch):
    run(*model.create)
    original = model.lock.read_bytes()
    clone = shutil.copytree(model.root, "clone")
    run("lock", clone, *model.create[2:])
    assert model.lock.read_bytes() == original
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1704067201")
    run(*model.create)
    now, then = map(json.loads, [model.lock.read_bytes(), original])
    assert now["root_sha256"] == then["root_sha256"]
    assert now["receipt_sha256"] != then["receipt_sha256"]


def test_stream_across_chunks(model):
    path = model.root / "model.bin"
    data = bytes(range(256)) * 9000
    path.write_bytes(data)
    run(*model.create)
    assert json.loads(model.lock.read_bytes())["files"]["model.bin"]["sha256"] == hashlib.sha256(data).hexdigest()
    with path.open("r+b") as stream:
        stream.seek(1 << 20)
        stream.write(b"!")
    assert "changed" in run(*model.verify, code=1)


@pytest.mark.parametrize("name", ["LICENSE", "parts/part.safetensors", "tokenizer.json", "weights.gguf"])
def test_single_byte_change(model, name):
    run(*model.create)
    with (model.root / name).open("r+b") as stream:
        stream.write(b"x")
    assert name in run(*model.verify, code=1)


@pytest.mark.parametrize("extra", ["unexpected.bin", "parts/script.py", ".hidden", "weightlock.json"])
def test_extra(model, extra):
    run(*model.create)
    (model.root / extra).touch()
    assert "unexpected" in run(*model.verify, code=1)


def test_missing(model):
    run(*model.create)
    (model.root / "LICENSE").unlink()
    assert "missing file: LICENSE" in run(*model.verify, code=1)


def test_embedded_lockfile_only(model):
    inside = model.root / "weightlock.json"
    run(*model.create[:-1], inside)
    run(*model.create[:-1], inside)
    run(*model.verify[:-1], inside)
    (model.root / "parts/weightlock.json").touch()
    run(*model.verify[:-1], inside, code=1)


@pytest.mark.parametrize("target", ["root", "nested", "file", "lock", "broken"])
def test_symlinks(model, target):
    run(*model.create)
    path = {"root": model.root, "nested": model.root / "parts", "file": model.root / "LICENSE",
            "lock": model.lock, "broken": model.root / "broken"}[target]
    if target != "broken":
        path.rename("moved")
    path.symlink_to(Path.cwd() / "moved")
    run(*model.verify, code=1)


def test_fifo_rejected_before_open(model):
    os.mkfifo(model.root / "source")
    assert "regular file" in run(*model.create, code=1)


@pytest.mark.parametrize("field,value", [("license", "Apache-2.0"), ("created_utc", "2024-01-01T00:00:01Z"),
                                         ("source_url", SOURCE + "x"), ("root_sha256", "0" * 64),
                                         ("schema", "weightlock/v2"), ("receipt_sha256", None),
                                         ("files", {}), ("files", {"../secret": {}}), ("new", 42)])
def test_tampered_manifest_rejected_by_both_commands(model, field, value):
    run(*model.create)
    record = json.loads(model.lock.read_bytes())
    record[field] = value
    model.lock.write_text(json.dumps(record))
    run(*model.verify, code=1)
    run(*model.report, code=1)
    assert not model.report[-1].exists()


@pytest.mark.parametrize("data", [b'{"x": 1, "x": 2}', b"[1]", b"{", b"\xff", b"NaN"])
def test_invalid_lock(model, data):
    model.lock.write_bytes(data)
    run(*model.verify, code=1)


@pytest.mark.parametrize("name,config,reason", [
    ("config.json", {"trust_remote_code": True}, "trust_remote_code"),
    ("parts/adapter_config.json", {"load": [{"trust_remote_code": "true"}]}, "trust_remote_code"),
    ("tokenizer_config.json", {"TRUST_REMOTE_CODE": 1}, "trust_remote_code"),
    ("tokenizer.json", {"url": "https://mirror.example/file.bin"}, "unpinned URL"),
    ("config.json", {"urls": ["HTTP://mirror.example/resolve/main/" + COMMIT]}, "unpinned URL"),
    ("config.json", {"model": {"path": SOURCE + "/resolve/abcdef12/file.bin"}}, "unpinned URL"),
    ("config.json", {"url": SOURCE + "/latest?key=" + COMMIT}, "unpinned URL"),
])
def test_audit_opt_in(model, name, config, reason):
    (model.root / name).write_text(json.dumps(config))
    run(*model.create)
    run(*model.verify)
    error = run(*model.verify, "--airgap-audit", code=1)
    assert reason in error and name in error


@pytest.mark.parametrize("data", ['{"trust_remote_code":true,"trust_remote_code":false}', "{", "NaN", "null"])
def test_unreadable_config_fails_closed(model, data):
    (model.root / "config.json").write_text(data)
    run(*model.create)
    run(*model.verify, "--airgap-audit", code=1)


@pytest.mark.parametrize("clean", [
    {"trust_remote_code": False, "sub": [{"trust_remote_code": None}]},
    {"name": "trust_remote_code", "comment": "trust_remote_code=true", "local": "../path"},
    {"weights": SOURCE + "/resolve/" + COMMIT + "/model.bin"},
    {"mirror": "https://mirror.example/" + "a" * 64 + "/tokenizer.json"},
    {"architectures": ["TinyModel"], "nested": [{"layers": 4}]},
])
def test_clean_configs(model, clean):
    (model.root / "config.json").write_text(json.dumps(clean))
    run(*model.create)
    assert "audit passed" in run(*model.verify, "--airgap-audit")


def test_receipt_available_offline_after_model_removed(model):
    (model.root / "a`<b>.bin").touch()
    run(*model.create)
    record = json.loads(model.lock.read_bytes())
    shutil.rmtree(model.root)
    run(*model.report)
    text = model.report[-1].read_text()
    for expected in ["Provenance & Integrity Receipt", SOURCE, "MIT", record["created_utc"],
                     record["receipt_sha256"], record["root_sha256"], *model.data]:
        assert expected in text
    assert any(line.startswith("    ") and 'a`<b>.bin' in line for line in text.splitlines())
    assert "VERIFIED" not in text
    run("receipt")
    assert model.report[-1].read_text() == text


def test_output_collisions(model):
    license_file = model.root / "LICENSE"
    run(*model.create[:-1], license_file, code=1)
    assert license_file.read_bytes() == b"MIT"
    run(*model.create)
    run(*model.report[:-1], model.lock, code=1)
    run(*model.verify)


def test_empty_directory(model):
    shutil.rmtree(model.root)
    model.root.mkdir()
    run(*model.create, code=1)
    assert not model.lock.exists()


@pytest.mark.parametrize("source", ["", "local", "file:///data", SOURCE + "?secret=value", "https://user:pass@host/"])
def test_invalid_source(model, source):
    model.create[3] = source
    run(*model.create, code=1)


def test_wrapper(model):
    subprocess.run([ROOT / "weightlock", *model.create], check=True)
    subprocess.run([ROOT / "weightlock", "verify", model.root], check=True)


@pytest.mark.parametrize("airgap,tamper,code", [("false", False, 0), ("true", False, 1),
                                             ("false", True, 1), ("maybe", False, 1)])
def test_action_shell(model, airgap, tamper, code):
    (model.root / "config.json").write_text('{"trust_remote_code":true}')
    run(*model.create)
    if tamper:
        (model.root / "model.bin").unlink()
    root = model.root.rename("test $(touch injected)")
    action = (ROOT / "action.yml").read_text()
    script = textwrap.dedent(action.split("      run: |\n")[1])
    assert "${{" not in script
    env = dict(os.environ, MODEL_DIR=str(root), LOCKFILE=str(model.lock),
               AIRGAP=airgap, GITHUB_ACTION_PATH=str(ROOT))
    result = subprocess.run(["bash", "-c", script], env=env)
    assert result.returncode == code
    assert not Path("injected").exists()


def test_receipt_does_not_overwrite_artifacts(model):
    run(*model.create)
    run(*model.report[:-1], model.root / "LICENSE", code=1)
    run(*model.verify)


def test_multiple_urls_in_one_string(model):
    urls = SOURCE + "/resolve/" + COMMIT + "/file," + SOURCE + "/latest"
    (model.root / "config.json").write_text(json.dumps({"mirrors": urls}))
    run(*model.create)
    assert "unpinned URL" in run(*model.verify, "--airgap-audit", code=1)


def test_single_leaf_and_default_clock(model, monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH")
    shutil.rmtree(model.root)
    model.root.mkdir()
    (model.root / "weights.bin").write_bytes(b"abc")
    run(*model.create)
    record = json.loads(model.lock.read_bytes())
    assert record["created_utc"].endswith("Z")
    leaf = b'\0["weights.bin",3,"' + hashlib.sha256(b"abc").hexdigest().encode() + b'"]'
    assert record["root_sha256"] == hashlib.sha256(leaf).hexdigest()
    run(*model.verify, "--airgap-audit")


def test_no_network_or_model_execution(model, tmp_path):
    marker = tmp_path / "executed"
    (model.root / "model.py").write_text("open('executed', 'w').close()")
    guard = """
import runpy, sys
def reject(event, _):
    if event.startswith("socket."):
        raise AssertionError(event)
sys.addaudithook(reject)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
    for command in (model.create, [*model.verify, "--airgap-audit"], model.report):
        subprocess.run([sys.executable, "-I", "-S", "-c", guard, ROOT / "weightlock.py", *command],
                       check=True)
    assert not marker.exists()


def test_quickstart_receipt_reproduces(tmp_path):
    root = tmp_path / "model"
    root.mkdir()
    (root / "weights.gguf").write_bytes(b"abc")
    (root / "config.json").write_bytes(b'{"trust_remote_code": false}\n')
    (root / "LICENSE").write_bytes(b"MIT\n")
    lockfile = tmp_path / "weightlock.json"
    receipt = tmp_path / "receipt.md"
    run("lock", root, "--license", "MIT", "--source-url", "https://mirror.example/releases/tiny",
        "--out", lockfile, env=dict(os.environ, SOURCE_DATE_EPOCH="1767225600"))
    run("verify", root, "--airgap-audit", "--lockfile", lockfile)
    run("receipt", "--lockfile", lockfile, "--out", receipt)
    assert receipt.read_bytes() == (ROOT / "examples/receipt.md").read_bytes()


def test_receipt_preserves_empty_artifacts(model):
    run(*model.create)
    blank = model.root / "notes.md"
    assert "non-receipt" in run(*model.report[:-1], blank, code=1)
    assert blank.read_bytes() == b""
    run(*model.verify)


@pytest.fixture
def engine():
    import importlib.util
    spec = importlib.util.spec_from_file_location("weightlock", ROOT / "weightlock.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("drift,reason", [
    ("missing", "missing file"), ("extra", "unexpected file"), ("size", "file changed")
])
def test_verify_preflights_entire_inventory_before_hashing(engine, model, drift, reason, monkeypatch):
    run(*model.create)
    if drift == "missing":
        (model.root / "z/empty").unlink()
    elif drift == "extra":
        (model.root / "z/surprise").write_bytes(b"123")
    else:
        (model.root / "z/empty").write_bytes(b"new")
    def too_late(*_args, **_kwargs):
        pytest.fail("hashed model bytes before rejecting mismatched inventory")
    monkeypatch.setattr(engine, "fingerprint", too_late)
    with pytest.raises(ValueError, match=reason):
        engine.verify(SimpleNamespace(model_dir=model.root, lockfile=model.lock, airgap_audit=False))


def test_large_manifest_rejected_before_parsing(engine, model, monkeypatch):
    with model.lock.open("wb") as f:
        f.truncate(16 * 1024 * 1024 + 1)
    def too_late(_data):
        pytest.fail("parsed oversized manifest")
    monkeypatch.setattr(engine, "parse_json", too_late)
    with pytest.raises(ValueError, match="lockfile exceeds"):
        engine.load_lock(model.lock)
    assert "lockfile exceeds" in run(*model.report, code=1)
    assert not model.report[-1].exists()


def test_limits_apply_to_issued_and_received_locks(engine, model, monkeypatch):
    run(*model.create)
    old = model.lock.read_bytes()
    args = SimpleNamespace(model_dir=model.root, out=Path("new.json"),
                           license="MIT", source_url=SOURCE)
    monkeypatch.setattr(engine, "FILE_LIMIT", len(model.data) - 1, raising=False)
    with pytest.raises(ValueError, match="file count"):
        engine.load_lock(model.lock)
    with pytest.raises(ValueError, match="file count"):
        engine.lock(args)
    assert not args.out.exists()
    monkeypatch.setattr(engine, "FILE_LIMIT", len(model.data))
    monkeypatch.setattr(engine, "LOCK_LIMIT", len(old) - 1, raising=False)
    with pytest.raises(ValueError, match="lockfile exceeds"):
        engine.lock(args)
    assert not args.out.exists()
    monkeypatch.setattr(engine, "LOCK_LIMIT", len(old))
    engine.lock(args)
    assert model.lock.read_bytes() == args.out.read_bytes() == old


def test_walk_limit_covers_empty_folders_and_nested_entries(engine, model, monkeypatch):
    (model.root / "many").mkdir()
    for n in range(4):
        (model.root / "many" / str(n)).mkdir()
    monkeypatch.setattr(engine, "TREE_LIMIT", len(model.data) + 2, raising=False)
    with pytest.raises(ValueError, match="directory entries"):
        engine.scan(model.root, model.lock)
    assert not model.lock.exists()


def test_documented_quickstart_recovers_in_fresh_copy(tmp_path):
    """A fresh user can follow the documented shell snippet through drift and recovery."""
    distribution = tmp_path / "clean distribution"
    distribution.mkdir()
    for name in ("weightlock", "weightlock.py", "README.md", "LICENSE"):
        shutil.copy(ROOT / name, distribution / name)
    demo = (distribution / "README.md").read_text().split("```sh\n", 1)[1].split("```")[0]
    env = dict(PATH=os.defpath, HOME=str(tmp_path), TMPDIR=str(tmp_path))
    result = subprocess.run(["sh", "-eu", "-c", demo], env=env, cwd=distribution,
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result
    assert "file changed: weights.gguf" in result.stderr
    assert result.stdout.count("VERIFIED 3 files") == 2
    receipt, = tmp_path.rglob("receipt.md")
    assert receipt.read_bytes() == (ROOT / "examples/receipt.md").read_bytes()
    assert (receipt.parent / "model/weights.gguf").read_bytes() == b"abc"
