# WeightLock

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-WeightLock%20Model%20Integrity-blue?logo=github)](https://github.com/marketplace/actions/weightlock-model-integrity)
[![WeightLock Go v1.0.0](https://img.shields.io/badge/WeightLock%20Go-v1.0.0%20%28604%20MB%2Fs%29-00ADD8?logo=go)](https://github.com/redpeak-software/weightlock-go/releases/tag/v1.0.0)

> **NEW — Need disk-speed model security scanning?** Try **[`weightlock-go` v1.0.0](https://github.com/redpeak-software/weightlock-go/releases/tag/v1.0.0)** — our pure-Go **604 MB/s** static binary scanner for `.safetensors`, `.gguf`, and PyTorch pickle RCE & AI-SBOM auditing with zero Python execution ([repo](https://github.com/redpeak-software/weightlock-go) · [DEV.to launch post & benchmarks](https://dev.to/redpeaksoftware/scanning-multi-gb-safetensors-gguf-pytorch-pickle-models-at-604-mbs-in-pure-go-zero-python-16lc)).

**Can you still verify the model you shipped if its upstream disappears?**

Record a local model directory once. At each handoff, compare every file against
the approved SHA-256 lockfile. A single changed byte, missing license or extra
script fails the check. Export a readable receipt even when the mirror is offline.

MIT licensed · Python 3.10+ standard library · No accounts, downloads or model runtime

[View the sample receipt](examples/receipt.md) from the synthetic demo.

## Try it with 3 bytes

Run from this directory in a POSIX shell. The example uses a fresh temporary
directory and synthetic data. For a real model, supply your own directory,
source mirror and declared SPDX identifier.

```sh
export PATH="$PWD:$PATH"
demo=$(mktemp -d)
cd "$demo"
mkdir model
printf abc > model/weights.gguf
printf '%s\n' '{"trust_remote_code": false}' > model/config.json
printf '%s\n' 'MIT' > model/LICENSE

# Fixed example time for reproducibility. Omit the prefix for a real capture.
SOURCE_DATE_EPOCH=1767225600 weightlock lock model --source-url https://mirror.example/releases/tiny \
  --license MIT --out weightlock.json
weightlock verify model --lockfile weightlock.json --airgap-audit
weightlock receipt --lockfile weightlock.json --out receipt.md

# Change one byte without changing file size. Expect exit 1.
printf abd > model/weights.gguf
if weightlock verify model --lockfile weightlock.json; then
  echo "Expected the changed sample to fail" >&2
  exit 1
else
  test "$?" -eq 1
fi

# Restore the known demo bytes and check the same approved baseline.
printf abc > model/weights.gguf
weightlock verify model --lockfile weightlock.json --airgap-audit
```

The launcher runs `python3 -I weightlock.py`. The Python file also works by itself.
Exit **0** means success, **1** means drift, invalid data, audit failure or I/O
error, and **2** indicates command usage errors. The first failure goes to stderr.

## Keep a trusted baseline

1. Review the original source and licensing independently. Use a public HTTP(S)
   source URL without credentials, query or fragment. The license field accepts
   one SPDX-shaped identifier. WeightLock does not consult a license registry.
2. Lock a stable local copy. Every regular file counts, including nested or hidden
   files, shards, `.safetensors`, `.gguf`, `.bin`, JSON, custom code and license
   text. Materialize links first. Symlinks and special files fail. Empty directories
   and permission changes are outside the inventory. Keep outputs outside the
   tree. Only the exact lockfile path is excluded if stored inside it.
3. Protect the reviewed lockfile separately, for example in a signed release.
   Never regenerate the baseline from the candidate in the verification job.
   A party able to replace both the manifest and model can recompute both hashes.
4. Run `verify` on a read-only snapshot before use. Review changes before
   deliberately renewing a lock. All license-file bytes and declared license
   metadata are covered. Changes on a remote site cannot be seen offline.
5. Archive the lockfile, verification result and Markdown receipt together.
   The receipt records the original UTC lock time and checks manifest consistency.
   It does not rerun verification, certify an upstream identity, establish
   redistribution rights or demonstrate regulatory compliance.

## Recover from a failed check

Keep the approved lock and the failed candidate separate. Recover the missing
or changed file from a known source, then repeat verification with the same
lock. If the upstream is unavailable, a receipt can describe the reviewed
inventory. It cannot recover lost model bytes. Verify independently before
approving a new baseline.

Use a fresh output path for each receipt. Existing non-receipt files, even
empty ones, are protected. A lockfile records file paths and source metadata.
Treat it and the receipt as private when these details are sensitive.

The CLI accepts lockfiles up to **16 MiB**, with up to **50,000 regular files**
and **100,000 directory entries** including subdirectories. It excludes the
exact embedded lockfile. Split larger collections into separate reviewed
directories before capture. Verification checks names and sizes before
hashing model files. A matching inventory still requires reading all
bytes, so set a runner timeout appropriate for the largest snapshot.

## Optional airgap check

`--airgap-audit` inspects nested JSON objects and arrays in `*config*.json` and
`tokenizer.json` (case-insensitive). It rejects malformed or duplicate-key JSON,
files above 64 MiB, and `trust_remote_code` values other than JSON false or null.
It flags HTTP(S) references without a full 40- or 64-hex revision path segment.
For `resolve`, `raw`, `blob` and `tree` routes the next segment must be the pin.
A branch, short hash or token in a query string does not count.

This is a syntax check. Even a pinned URL can be unreachable or unsafe. A local
runtime still needs isolation and offline settings. The tool never imports
model code, decodes weights, contacts a mirror or checks a publisher signature.

## GitHub Action

Install from [GitHub Marketplace](https://github.com/marketplace/actions/weightlock-model-integrity) using `redpeak-software/weightlock-action@v1` (or vendor this directory in
`.github/actions/weightlock/` in a trusted checkout). Run this step **after**
staging the local model and approved lockfile on a runner with Bash and
Python 3.10+. Keep the workflow, action and lockfile protected from changes by
the candidate. The action only verifies. It installs nothing, makes no network
requests and uploads no files.

```yaml
- name: Check model before packaging
  uses: redpeak-software/weightlock-action@v1
  with:
    model-dir: artifacts/model
    lockfile: approved/weightlock.json
    airgap-audit: 'true'
```

## Reproduce a receipt

Set `SOURCE_DATE_EPOCH` to an integer UTC Unix timestamp for byte-identical
locks and receipts. Otherwise the lock uses the current UTC second.
The v1 content root stays stable across directory moves and clock changes.

- Sort relative POSIX paths by Unicode code point. Encode JSON with Python
  `json.dumps(sort_keys=True, ensure_ascii=True, separators=(",", ":"))` as ASCII.
- Hash each byte prefix `0x00` followed by the encoded array
  `[path, size_in_bytes, lowercase_sha256_hex]`. Hash `0x01` plus each pair of
  raw child digests from left to right. Promote an odd last node unchanged.
  Repeat until one node remains. Its lowercase hex is `root_sha256`.
- `receipt_sha256` hashes the encoded object containing only `schema`,
  `created_utc`, `source_url`, `license` and `root_sha256`.
  A timestamp or declaration change therefore changes the receipt.

From the project root, run `python3 -m pytest -q` with pytest installed for
development. Tests use generated local fixtures.

## Hosted API / Paid MCP Tool (Pay-Per-Audit)

Auditing agent skills or MCP servers alongside your model artifacts?

- **[MCP Security Auditor on Apify Store](https://apify.com/redpeaksoftware/redpeak-mcp-security-auditor)** — `$0.10/audit` pay-per-audit hosted REST API and MCP tool.

## Related Tools & Skills

- **Free Browser MCP & `SKILL.md` Security Scanner (Zero Upload):** [redpeaksoftware.com/mcp-audit](https://redpeaksoftware.com/mcp-audit) (`connect-src 'none'`, `LeaderboardCoup` `SKL-001`–`SKL-004`)
- **Pure-Go High-Speed Scanner (`604 MB/s`, zero Python):** [`redpeak-software/weightlock-go` v1.0.0](https://github.com/redpeak-software/weightlock-go/releases/tag/v1.0.0) ([source](https://github.com/redpeak-software/weightlock-go) · [DEV.to launch post](https://dev.to/redpeaksoftware/scanning-multi-gb-safetensors-gguf-pytorch-pickle-models-at-604-mbs-in-pure-go-zero-python-16lc)) — `.safetensors`, `.gguf`, and PyTorch pickle RCE & AI-SBOM static binary
- **Red Peak Open-Source Actions Suite:**
  - [canarycell-action (`v1.1.0`)](https://github.com/redpeak-software/canarycell-action) — Pre-install security gate & `canarycell scan-skills` (`LeaderboardCoup` guard) for `SKILL.md` files and MCP servers
  - [tracekeel-action](https://github.com/redpeak-software/tracekeel-action) — Forensic flight recorder and CI gate for AI coding-agent transcripts
  - [QueryTroll SQL Cost Gate](https://github.com/marketplace/actions/querytroll-sql-cost-gate) ([source](https://github.com/redpeak-software/querytroll-action)) — Live GitHub Marketplace Action for Snowflake & BigQuery SQL/dbt cost checks
- **Agent Skills CLI:** `npx skills add redpeak-software/skills`
- **IDE Extensions (VS Code Marketplace & Open VSX):** [CanaryCell MCP & Skill Security Linter](https://marketplace.visualstudio.com/items?itemName=redpeak-software.canarycell-mcp-security-linter) ([Open VSX `v1.1.0`](https://open-vsx.org/extension/redpeak-software/canarycell-mcp-security-linter)) · [QueryTroll SQL Cost Linter](https://marketplace.visualstudio.com/items?itemName=redpeak-software.querytroll-sql-cost-linter) ([Open VSX](https://open-vsx.org/extension/redpeak-software/querytroll-sql-cost-linter))
- **Paid Offline Developer & Ops Tools (itch.io):** [redpeaksoftware.itch.io](https://redpeaksoftware.itch.io/) (`9` instant-download tools, `$15–$39`)
- **Publisher:** [Red Peak Software](https://redpeaksoftware.com/)

## Live Paid Tools & Team Options

Offline verification and receipts stay free under MIT. WeightLock enterprise team tiers (see [TIERS.md](TIERS.md)) remain closed, while live paid products are available today:

- **QueryTroll Founding Team — LIVE NOW (`$199/mo` / `$1,990/yr` via Paddle):** [querytroll.com/pricing](https://querytroll.com/pricing) — Automated PR merge blocking and monthly USD budget enforcement for Snowflake, BigQuery & dbt
- **Hosted MCP & Skill Security Audits ($0.10/audit on Apify Store):** [apify.com/redpeaksoftware/redpeak-mcp-security-auditor](https://apify.com/redpeaksoftware/redpeak-mcp-security-auditor)
- **9 Offline Developer & Ops Tools ($15–$39 one-time on itch.io):** [redpeaksoftware.itch.io](https://redpeaksoftware.itch.io/)

## License, Non-Affiliation & AS-IS Disclaimer

[MIT License](LICENSE) · © 2026 Red Peak Software LLC (Wyoming, USA).

**Independent Publisher & Non-Affiliation:** WeightLock is independent software published by Red Peak Software LLC and is not affiliated with, endorsed by, or sponsored by Hugging Face, GitHub, Inc., Apify Technologies s.r.o., or itch.io.

**AS-IS Notice:** Integrity digests and lockfile receipts are provided **AS IS** without warranty of any kind. Support: `support@redpeaksoftware.com`.
