<div align="center">

# HexForge Security Lite

**Web security review with evidence, context and readable reports.**

[Demo](https://hexforge-security-lite.onrender.com) · [Website](https://hexforgeai.dev/) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Runtime dependencies: standard library](https://img.shields.io/badge/runtime-standard%20library-blue)

</div>

HexForge Security Lite is an open-source Python tool for reviewing observable
web security configuration. It combines a browser interface, JSON API and CLI
with modular checks, validation, deduplication and conservative risk scoring.
It is intended for developers, students and defensive reviewers working on
applications they own or are authorized to assess.

The project focuses on explaining **what was observed, where it appeared and
what to review next**. Findings are review guidance rather than automatic
proof of exploitability. It is an independently maintained project; no
production adoption, download counts or accuracy guarantees are claimed here.

## Quick start

Requires Python 3.10 or newer. The runtime uses only the Python standard library;
no third-party package installation is needed.

```bash
git clone https://github.com/BP202302/hexforge-security-lite.git
cd hexforge-security-lite
python3 -B server.py
```

Open **http://127.0.0.1:8000**. The server listens on `0.0.0.0` by default;
restrict network access when running locally. To choose another port:

```bash
PORT=10000 python3 -B server.py
```

PowerShell users can set `$env:PORT = "10000"` before running
`python -B server.py`.

### Docker

```bash
docker build -t hexforge-security-lite .
docker run --rm -p 127.0.0.1:8000:8000 hexforge-security-lite
```

### Command line

Run from the repository root so Python can resolve the local package:

```bash
python3 -B -m cli.hexforge https://example.com --pretty
```

Replace the example URL with an authorized target.

## What it checks

| Area | Observations |
| --- | --- |
| Browser protections | CSP, HSTS, Referrer-Policy, Permissions-Policy, MIME and framing protections |
| Cookies | Presence of Secure, HttpOnly and SameSite attributes |
| Cross-origin policy | Observable CORS headers with context-sensitive classification |
| Transport and responses | HTTPS, certificate summary, redirects, cache and content-type hints |
| HTML and JavaScript | Forms, comments, metadata, linked resources, mixed content and endpoint references |
| Discovery | robots.txt, sitemap.xml and security.txt observations |
| HTTP methods | Optional low-impact OPTIONS probe; advertised methods are not proof of authorization bypass |

Cookie checks inspect attribute names rather than matching words in cookie
names, values or paths. This avoids overlooking missing flags when a value
happens to contain a word such as `secure`.

## Request behavior and limits

Lite fetches the target and may make additional requests for discovery files,
linked JavaScript, a TLS handshake and an OPTIONS probe. It is primarily passive
analysis with an optional low-impact method check, rather than an offline-only
or single-request scanner. It does not submit exploit payloads, brute-force
credentials or execute advertised state-changing methods.

Current implementation limits include:

- 50 distinct normalized target URLs per engine instance; restarting resets this state.
- A server scan rate limit of 20 requests per client IP per 60 seconds.
- An 8,192-byte API request body limit.
- Bounded response bodies and request timeouts.
- Cookie analysis uses the available response-header mapping. Repeated
  `Set-Cookie` headers may be collapsed by the fetcher, so a report is not a
  complete audit of every cookie or authenticated session.

The bundled server is a lightweight HTTP server, not a hardened multi-tenant
hosting platform. Review access controls and network isolation before exposing
it publicly. Reports include response headers and evidence; treat exports as
potentially sensitive.

## API

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/health` | Service health and version |
| GET | `/api/meta` | Modules, datasets and feature flags |
| POST | `/api/scan` | Analyze a target supplied in the `url` field |
| POST | `/api/waitlist` | Optional notification signup with explicit consent |

```bash
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}'
```

A successful scan returns `ok`, `version`, `url`, `final_url`, `status`,
`headers`, `findings`, `count`, `limit`, `modules`, `summary`, `surface_map`,
`generated_at` and `error`. Risk information is under `summary`, rather than
an assumed top-level `risk_score` field. Handle HTTP errors and inspect `ok`.

Each finding includes severity, confidence, location, evidence, recommendation,
classification (`Confirmed`, `Review` or `Informational`) and a precision note.
Even a `Confirmed` observation requires application context to establish impact.

## Configuration

Set environment variables before starting the server or CLI.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8000` | HTTP server port |
| `HEXFORGE_ENABLE_LITE_ACTIVE` | `1` | Enable the low-impact OPTIONS module; `0` disables it |
| `HEXFORGE_ENABLE_PLUGINS` | `1` | Load local Lite plugins; `0` disables them |
| `HEXFORGE_ENABLE_WAITLIST` | `1` | Enable notification signup; `0` disables it |

Plugins execute local Python code. Load only plugins you trust.
Signup data, when enabled, is stored locally under `data/pro_waitlist.jsonl`;
do not commit that file or personal information.

## Validation

The tests and self-check use controlled fixtures, with network functions
replaced by local test doubles. They validate behavior, not real-world detection
rates or external benchmark performance.

```bash
python3 -B -m unittest discover -s tests
python3 -B scripts/self_check.py
```

The self-check covers 14 fixture profiles across three passes. Cookie regression
tests cover misleading names and values, path strings, case, whitespace,
partially missing attributes and the existing HTTP policy.

## Project structure

| Path | Responsibility |
| --- | --- |
| `hexforge_lite/engine/` | Scan orchestration and report construction |
| `hexforge_lite/modules/` | Observation and detection modules |
| `hexforge_lite/validators/` | Context, confidence and severity refinement |
| `hexforge_lite/scoring/`, `output/` | Risk summaries and result ordering |
| `api/`, `server.py` | JSON routes and browser HTTP server |
| `website/` | Browser interface |
| `cli/`, `examples/` | CLI and usage examples |
| `tests/`, `scripts/` | Offline regression tests and self-checks |
| `docs/`, `datasets/`, `rules/` | Design notes and reference data |
| `bounty-assets/`, `hive-receipt-scout-agent/` | Separate work; not required to run the scanner |

Further reading: [architecture](docs/architecture.md),
[validation](docs/validation.md), [scoring](docs/scoring.md) and
[Lite boundaries](docs/lite-boundaries.md).

## Screenshots

Screenshots illustrate the interface; they do not establish detection accuracy.

![Scanner interface](screenshots/scanner.png)
![Report overview](screenshots/report-overview.png)

More: [landing page](screenshots/landing.png) and
[evidence and recommendations](screenshots/evidence-recommendations.png).

## Contributing and roadmap

Useful contributions include reproducible bug reports, better validation,
false-positive reductions, offline fixtures, accessibility improvements and
clearer documentation. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow.
Report security issues through [SECURITY.md](SECURITY.md).

Near-term work focuses on detection precision, complete cookie-header handling,
report usability and installation documentation. Planned work is not a promise
of an implemented feature. See [CHANGELOG.md](CHANGELOG.md) for delivered changes
and [roadmap](docs/roadmap.md) for broader direction.

## License and ownership

The original Lite scanner code and documentation are licensed under the
[MIT License](LICENSE), which permits use, modification, redistribution and
commercial use while preserving the copyright and license notice.

Names, logos and brand graphics remain separately reserved under
[TRADEMARKS.md](TRADEMARKS.md). Unrelated submissions and third-party material
are separately governed; see [LICENSE-SCOPE.md](LICENSE-SCOPE.md).
The public Lite license does not grant rights to any separate private Pro or
Specter implementation.

Maintained by **Brandon Steven Barrera Portillo** in El Salvador.
[Support development](https://www.paypal.com/donate/?hosted_button_id=S3335NNBYZXES).
