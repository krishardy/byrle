# A detector can be a service, asked over HTTP with a shared key

- **Number:** 0150
- **Status:** Implemented 2026-11-26. `src/analysis/detector/service.rs`,
  `src/analysis/detector.rs` (`configured`), `container/guarddog-service.py`,
  `container/Containerfile.guarddog`, `scripts/make/start-guarddog.sh` (`make
  start-guarddog`), `deployment/compose/compose.yaml` (`guarddog`).
- **Supersedes:** [guarddog-container](0146-guarddog-container.md), whose
  `container/guarddog-byrle.sh` started a container for each scan.
- **Amends:** [detectors](0092-detectors.md).

## Decision

A `BYRLE_DETECTORS` entry whose value is an `http://` or `https://` URL is a detector service.
Any other value is a command, as before.

```
BYRLE_DETECTORS=guarddog=http://guarddog:8000
BYRLE_DETECTOR_KEY=<openssl rand -hex 32>
```

0146 ran `podman run` for each scan. When byrle runs in a container, as the release image
does, that needs a container runtime inside byrle's container. A service runs in a
container beside byrle's, and byrle reaches it over the network.

## The protocol

Each request carries `Authorization: Bearer <BYRLE_DETECTOR_KEY>`.

| Request | Answer | byrle uses it for |
|---|---|---|
| `GET /version` | `{"version": "3.2.0", "ecosystems": ["cargo", "go", "npm", "pypi"]}` | the detector's version, at startup; `reads`, so a version of another ecosystem is not sent |
| `POST /scan` `{"ecosystem", "name", "version"}` | the JSON a detector prints: `results` and `errors` | its findings, read as a command's are |
| `GET /health` | `"ok"`, with no key | the container's health check |

| Rule | Why |
|---|---|
| `/version` must answer at startup | a service that does not answer refuses the start, as a command that prints no version does |
| the key has at least 32 characters, of visible ASCII | a short key can be guessed; a header carries ASCII |
| a scan is given up after 300 s, and an answer past 16 MiB is refused | a command's limits, `detector::TIMEOUT` and `MAX_OUTPUT_BYTES` |
| a non-2xx answer stores nothing | as a command's non-zero exit |
| `authorization` is a credential header | a redirect stays on the service's origin (0133) |

`BYRLE_DETECTOR_KEY` is one key for every service. A plain `http://` URL is accepted. The key
and the package name then travel unencrypted, so the service and byrle should share a
network nothing else is on, such as a compose network.

## The GuardDog service

`container/guarddog-service.py` uses only the standard library: the image has no pip. It
removes `BYRLE_DETECTOR_KEY` from its environment at start. It runs GuardDog for each scan
with `PATH`, `HOME`, the CA and cache paths and the forward proxies, and no other variable. A
scan of `maven`, an option-like name, or characters no registry uses is a 400. Two scans run
at once (`GUARDDOG_SERVICE_SCANS`), and each gets a temporary directory of its own.

byrle's `cargo` is GuardDog's `crates`. GuardDog 3.2.0 scans no Maven.

GuardDog runs as the service's user, so a scan that took control of GuardDog could read the
key from the service's memory. With it, a scan could ask a detector service for scans. It
could ask byrle for nothing.

| Where | How |
|---|---|
| byrle on the host | `make guarddog-image`, then `make start-guarddog`: `127.0.0.1:8090`, the key in `$XDG_STATE_HOME/byrle/detector-key`, mode 0600 |
| `deployment/compose` | `docker compose --profile guarddog up -d`, built from `container/`; given `BYRLE_DETECTOR_KEY` alone of `.env` |

Both run it read-only, with a 1 GiB `/tmp` tmpfs, no capabilities, `no-new-privileges`, 256
processes and 2 GiB of memory, as 0146 did.

## Measured

On 2026-11-26, with byrle on the host and `make start-guarddog`:

| Asked | Answered |
|---|---|
| `GET /version`, no key | 401 |
| `GET /version` | `{"version": "3.2.0", "ecosystems": ["cargo", "go", "npm", "pypi"]}` |
| `POST /scan` name `--help` | 400 |
| `POST /scan` ecosystem `maven` | 400 |
| `POST /scan` `ms@2.1.3` | 200 in 4.4 s |

After `byrle artifact reanalyze --npm ms@2.1.3`, the tarball's first fetch was a 503 and the
next a 200. `artifact show` then listed `guarddog capability-process-spawn` at
`package/index.js:53`.
