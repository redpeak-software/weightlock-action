#!/usr/bin/env python3
"""WeightLock v1. Record and verify a local model tree without loading it."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
from urllib.parse import urlsplit

SCHEMA = "weightlock/v1"
RECEIPT_TITLE = "# WeightLock · Provenance & Integrity Receipt"
CHUNK = 1024 * 1024
CONFIG_LIMIT = 64 * CHUNK
LOCK_LIMIT = 16 * CHUNK
FILE_LIMIT = 50_000
TREE_LIMIT = 100_000
SHA256 = re.compile("[0-9a-f]{64}")
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
PIN = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError("invalid JSON constant")


def parse_json(raw):
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def merkle_root(files):
    """Domain-separated leaves and branches. Promote an unpaired leaf unchanged."""
    level = [hashlib.sha256(b"\x00" + canonical([name, info["size"], info["sha256"]])).digest()
             for name, info in sorted(files.items())]
    while len(level) > 1:
        pairs = zip(level[::2], level[1::2])
        parents = [hashlib.sha256(b"\x01" + left + right).digest() for left, right in pairs]
        if len(level) % 2:
            parents.append(level[-1])
        level = parents
    return level[0].hex()


def receipt_digest(record):
    fields = ["schema", "created_utc", "source_url", "license", "root_sha256"]
    return hashlib.sha256(canonical({key: record[key] for key in fields})).hexdigest()


def timestamp():
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    now = (datetime.now(timezone.utc) if epoch is None
           else datetime.fromtimestamp(int(epoch), timezone.utc))
    return now.isoformat(timespec="seconds").replace("+00:00", "Z")


def check_metadata(source, license_id):
    require(isinstance(source, str) and not re.search(r"[\s\x00-\x1f\\]", source),
            "invalid source URL")
    url = urlsplit(source)
    require(url.scheme in ("https", "http") and url.hostname and url.username is None
            and not url.query and not url.fragment and url.port != 0,
            "use a public HTTP(S) source URL without credentials, query or fragment")
    require(isinstance(license_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*\+?", license_id),
            "expected a single SPDX license identifier")


def check_name(name):
    path = PurePosixPath(name)
    require(path.parts and path.as_posix() == name and not path.is_absolute()
            and ".." not in path.parts and "\\" not in name
            and not re.search(r"[\x00-\x1f\x7f\ud800-\udfff]", name),
            "invalid artifact path")


def load_lock(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), "expected a regular lockfile")
    require(info.st_size <= LOCK_LIMIT, "lockfile exceeds size limit")
    with path.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "lockfile changed before read")
        data = stream.read(LOCK_LIMIT + 1)
    require(len(data) <= LOCK_LIMIT, "lockfile exceeds size limit")
    record = parse_json(data)
    fields = {"schema", "created_utc", "source_url", "license", "files",
              "root_sha256", "receipt_sha256"}
    require(isinstance(record, dict) and set(record) == fields and record["schema"] == SCHEMA,
            "invalid lockfile schema")
    check_metadata(record["source_url"], record["license"])
    when = record["created_utc"]
    require(isinstance(when, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", when),
            "invalid UTC timestamp")
    datetime.strptime(when, UTC_FORMAT)
    files = record["files"]
    require(isinstance(files, dict) and files, "empty or invalid inventory")
    require(len(files) <= FILE_LIMIT, "file count exceeds limit")
    for name, info in files.items():
        check_name(name)
        require(isinstance(info, dict) and set(info) == {"size", "sha256"}
                and type(info["size"]) is int and info["size"] >= 0
                and isinstance(info["sha256"], str) and SHA256.fullmatch(info["sha256"]),
                "invalid file entry")
    require(record["root_sha256"] == merkle_root(files), "invalid file root")
    require(record["receipt_sha256"] == receipt_digest(record),
            "receipt mismatch (check license, source and timestamp)")
    return record


def pinned(url):
    parts = urlsplit(url)
    if not parts.hostname:
        return False
    segments = parts.path.split("/")
    for index, segment in enumerate(segments[:-1]):
        if segment in ("resolve", "raw", "blob", "tree"):
            return bool(PIN.fullmatch(segments[index + 1]))
    return any(PIN.fullmatch(part) for part in segments)


def audit(value, name):
    if isinstance(value, dict):
        for key, child in value.items():
            if key.casefold() == "trust_remote_code":
                require(child is False or child is None,
                        f"{name}: unsafe trust_remote_code (expected false or null)")
            audit(child, name)
    elif isinstance(value, list):
        for child in value:
            audit(child, name)
    elif isinstance(value, str):
        for match in re.finditer(r"""https?://(?:(?!https?://)[^\s<>"'])+""", value, re.I):
            require(pinned(match.group()), f"{name}: unpinned URL")


def fingerprint(path, name, airgap):
    # Audit only bytes that went into the digest. Weight files are never buffered.
    lower = path.name.lower()
    inspect = airgap and lower.endswith(".json") and ("config" in lower or lower == "tokenizer.json")
    data = bytearray()
    digest = hashlib.sha256()
    size = 0
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), f"{name}: expected regular file")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(before, opened), f"{name}: replaced during scan")
        while block := stream.read(CHUNK):
            size += len(block)
            digest.update(block)
            if inspect:
                require(size <= CONFIG_LIMIT, f"{name}: audit input exceeds 64 MiB")
                data.extend(block)
    after = path.lstat()
    require(os.path.samestat(before, after) and before.st_size == size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns,
            f"{name}: changed during scan")
    if inspect:
        try:
            config = parse_json(data)
        except ValueError as exc:
            raise ValueError(f"{name}: invalid JSON ({exc})") from exc
        require(isinstance(config, (dict, list)), f"{name}: expected JSON object or array")
        audit(config, name)
    return {"size": size, "sha256": digest.hexdigest()}


def scan(directory, lockfile, airgap=False, expected=None):
    require(stat.S_ISDIR(directory.lstat().st_mode), "expected a real model directory")
    root = directory.resolve(strict=True)
    excluded = lockfile.resolve()
    sizes = {}
    visited = name_bytes = 0
    pending = [root]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                path = Path(entry.path)
                name = path.relative_to(root).as_posix()
                check_name(name)
                info = entry.stat(follow_symlinks=False)
                require(not stat.S_ISLNK(info.st_mode), f"{name}: symlink rejected")
                if path == excluded and stat.S_ISREG(info.st_mode):
                    continue
                visited += 1
                require(visited <= TREE_LIMIT, "too many directory entries")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                    continue
                require(stat.S_ISREG(info.st_mode), f"{name}: expected regular file")
                require(len(sizes) < FILE_LIMIT, "file count exceeds limit")
                name_bytes += len(canonical(name))
                require(name_bytes <= LOCK_LIMIT, "lockfile exceeds size limit")
                sizes[name] = info.st_size

    # Reject missing, extra and resized shards before reading even the first weight.
    if expected is not None:
        for name in sorted(expected.keys() | sizes.keys()):
            require(name in expected, f"unexpected file: {name}")
            require(name in sizes, f"missing file: {name}")
            require(sizes[name] == expected[name]["size"], f"file changed: {name}")

    files = {}
    for name in sorted(sizes):
        result = fingerprint(root / name, name, airgap)
        require(result["size"] == sizes[name], f"{name}: changed during scan")
        if expected is not None:
            require(result == expected[name], f"file changed: {name}")
        files[name] = result
    return files


def write_output(path, content):
    require(not path.is_symlink(), "symlink output rejected")
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write(content.encode("utf-8"))
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def lock(args):
    check_metadata(args.source_url, args.license)
    if args.out.exists() or args.out.is_symlink():
        require(stat.S_ISREG(args.out.lstat().st_mode), "expected regular lock output")
        with args.out.open("rb") as stream:
            require(stream.read(1) == b"{", "refusing to replace a non-lock file")
        load_lock(args.out)  # Never overwrite a model artifact mistaken for the output.
    files = scan(args.model_dir, args.out)
    require(files, "cannot lock an empty directory")
    record = {"schema": SCHEMA, "created_utc": timestamp(), "source_url": args.source_url,
              "license": args.license, "files": files, "root_sha256": merkle_root(files)}
    record["receipt_sha256"] = receipt_digest(record)
    content = json.dumps(record, sort_keys=True, indent=2) + "\n"
    require(len(content) <= LOCK_LIMIT, "lockfile exceeds size limit")
    write_output(args.out, content)
    print(f"LOCKED {len(files)} files | root SHA-256 {record['root_sha256']}")


def verify(args):
    record = load_lock(args.lockfile)
    expected = record["files"]
    actual = scan(args.model_dir, args.lockfile, args.airgap_audit, expected)
    suffix = " | airgap audit passed" if args.airgap_audit else ""
    print(f"VERIFIED {len(actual)} files | receipt SHA-256 {record['receipt_sha256']}{suffix}")


def receipt(args):
    record = load_lock(args.lockfile)
    require(args.out.resolve() != args.lockfile.resolve(), "receipt cannot replace the lockfile")
    files = record["files"]
    if args.out.exists():
        require(stat.S_ISREG(args.out.lstat().st_mode), "expected regular receipt output")
        with args.out.open("rb") as stream:
            header = stream.readline(128)
            require(header == (RECEIPT_TITLE + "\n").encode(),
                    "refusing to replace a non-receipt file")
    lines = [RECEIPT_TITLE, "",
             f"**Recorded (UTC)** {record['created_utc']}  ",
             f"**Inventory** {len(files):,} files · {sum(f['size'] for f in files.values()):,} bytes  ",
             f"**Declared license** `{record['license']}`", "",
             "### Declared source", "", "    " + json.dumps(record["source_url"]), "",
             "### SHA-256 evidence", "",
             f"    Receipt  {record['receipt_sha256']}", f"    Root     {record['root_sha256']}", "",
             "The lockfile is internally consistent. Source and license are operator declarations. "
             "Run `weightlock verify` against a trusted lockfile to check local bytes. "
             "This receipt makes no claim of publisher identity, safety or legal compliance.", "",
             "### Inventory", "", "    SHA-256                                                           Bytes  Path"]
    for name, info in sorted(files.items()):
        lines.append(f"    {info['sha256']}  {info['size']:>10}  {json.dumps(name)}")
    write_output(args.out, "\n".join(lines) + "\n")
    print(f"RECEIPT {record['receipt_sha256']}")


def main():
    parser = argparse.ArgumentParser(prog="weightlock", description=__doc__)
    commands = parser.add_subparsers(required=True)
    for handler, description in [(lock, "Record local files"), (verify, "Compare local files"),
                                 (receipt, "Render a Markdown receipt")]:
        command = commands.add_parser(handler.__name__, help=description, allow_abbrev=False)
        command.set_defaults(handler=handler)
        if handler != receipt:
            command.add_argument("model_dir", type=Path)
        if handler == lock:
            command.add_argument("--source-url", required=True)
            command.add_argument("--license", required=True, metavar="SPDX")
        else:
            command.add_argument("--lockfile", type=Path, default=Path("weightlock.json"))
        if handler == verify:
            command.add_argument("--airgap-audit", action="store_true", help="Inspect JSON config risks")
        else:
            default = "weightlock.json" if handler == lock else "receipt.md"
            command.add_argument("--out", type=Path, default=Path(default))
    args = parser.parse_args()
    try:
        args.handler(args)
    except (OSError, ValueError, OverflowError, RuntimeError) as exc:
        print("WeightLock failed:", ascii(str(exc)), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
