# Third-party software

Aurum NOX is MIT licensed (see `LICENSE`). The container image also contains
the following software, used unchanged under its own license.

| Component | Version | License | Use |
|---|---|---|---|
| Vector (Datadog) | 0.53.0 | MPL-2.0 (`licenses/MPL-2.0.txt`) | flow filtering and sums inside the container; binary copied unchanged from the official `timberio/vector` image, source at https://github.com/vectordotdev/vector |
| Python | 3.12 | PSF-2.0 | runtime (official `python:3.12-slim` image, Debian packages under their own licenses) |
| FastAPI | 0.168.3 | MIT | HTTP API |
| Starlette | 1.7.0 | BSD-3-Clause | HTTP toolkit used by FastAPI |
| Pydantic, pydantic-core | 2.13.5, 2.46.5 | MIT | used by FastAPI |
| Uvicorn | 0.54.0 | BSD-3-Clause | HTTP server |
| h11 | 0.16.0 | MIT | used by Uvicorn |
| click | 8.5.0 | BSD-3-Clause | used by Uvicorn |
| AnyIO | 4.15.1 | MIT | used by Starlette |
| idna | 3.20 | BSD-3-Clause | used by AnyIO |
| sniffio | 1.3.1 | MIT or Apache-2.0 | used by AnyIO |
| typing-extensions | 4.16.0 | PSF-2.0 | used by Pydantic |
| typing-inspection, annotated-types, annotated-doc | 0.4.4, 0.8.0, 0.0.7 | MIT | used by Pydantic and FastAPI |
| opentelemetry-api | 1.45.0 | Apache-2.0 | required by FastAPI; not configured by aunox |
| PyYAML | 6.0.3 | MIT | settings file |

The image of the optional anomaly detector contains:

| Component | Version | License | Use |
|---|---|---|---|
| Python | 3.12 | PSF-2.0 | runtime (official `python:3.12-slim` image, Debian packages under their own licenses) |
| Drain3 | 0.9.11 | MIT | log template mining |
| cachetools | 4.2.1 | MIT | used by Drain3 |
| jsonpickle | 1.5.1 | BSD-3-Clause | used by Drain3 |

The license texts of the Python packages are inside the images, in each package's `dist-info` directory.

Alarm labels use MITRE ATT&CK® technique ids and names.
© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
Terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

Graylog is not part of Aurum NOX. Aurum NOX only receives GELF messages from
Graylog and provides content packs (JSON files written for this project) that a
Graylog administrator installs.

The web UI uses the system font stack; no fonts are bundled.
