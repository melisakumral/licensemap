<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="licensemap" width="320">
  </picture>
</p>

<p align="center">Lists the license of every dependency, flags the ones that clash with your project license, and writes the SBOM.</p>

<p align="center">
  <a href="https://github.com/melisakumral/licensemap/actions/workflows/ci.yml"><img src="https://github.com/melisakumral/licensemap/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/melisakumral/licensemap/actions/workflows/codeql.yml"><img src="https://github.com/melisakumral/licensemap/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

## What it does

A project is built mostly from other people's code. Every dependency comes
with a license, and some licenses do not mix: a GPL library inside an MIT
product, or an AGPL database client behind a closed-source service, can turn
into a legal problem long after the code shipped.

licensemap reads `go.mod`, `package.json` and `requirements.txt`, follows each
dependency to the code installed on disk (the Go module cache or `vendor/`,
`node_modules`, a Python virtual environment) and works out its license from
the declared metadata or from the text of its license file. It then:

- lists every package with its license, category and where the license was
  read from (table, JSON or Markdown, as a list or a tree);
- checks each license against the project's own license with documented
  compatibility rules for permissive, weak copyleft, strong copyleft and
  network copyleft licenses;
- applies a policy file (allowed and denied licenses or categories,
  exceptions) and exits with status 3 on violations, for CI;
- writes an SBOM, the project's list of ingredients, as SPDX 2.3 JSON or
  CycloneDX 1.5 JSON;
- serves a local dashboard whose dependency tree colours each branch by
  license category and makes problem branches pulse.

It never touches the network. Anything it cannot identify locally is
reported as `unknown` rather than guessed.

## Architecture

```mermaid
flowchart LR
    M[(go.mod<br/>package.json<br/>requirements.txt)] --> MF[manifest<br/>parsers]
    MF --> SC[scan<br/>module cache, node_modules,<br/>site-packages]
    SC --> DT[detect<br/>SPDX tag, key phrase,<br/>trigram similarity]
    DT --> SP[spdx<br/>catalog, aliases,<br/>expressions]
    SC --> PO[policy<br/>allow, deny, exceptions]
    PO --> CO[compat<br/>rules, matrix]
    SC --> SB[sbom<br/>SPDX 2.3, CycloneDX 1.5]
    PO --> RE[report<br/>table, json, markdown]
    PO --> SV[server<br/>API, SSE, token]
    SV --> UI[embedded dashboard]
```

Standard library only; the dashboard is embedded with `go:embed`. See
[docs/architecture.md](docs/architecture.md) for the detection steps and the
compatibility rules.

## Screenshots

| Overview | Dependency tree |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Dependency tree](docs/screenshots/tree.png) |
| **Licenses** | **Compatibility matrix** |
| ![Licenses](docs/screenshots/licenses.png) | ![Compatibility matrix](docs/screenshots/matrix.png) |
| **SBOM** | **About** |
| ![SBOM](docs/screenshots/sbom.png) | ![About](docs/screenshots/about.png) |

The dashboard has a dark theme as well:

![Dependency tree, dark theme](docs/screenshots/tree-dark.png)

## Install

```sh
go install github.com/melisakumral/licensemap/cmd/licensemap@latest
```

Or download a binary for Linux, macOS or Windows (amd64 and arm64) from the
[releases page](https://github.com/melisakumral/licensemap/releases). To build
from a checkout: `make build` (output in `bin/`).

## Usage

```
licensemap scan  [flags] [dir]   list every dependency with its license
licensemap check [flags] [dir]   check licenses against a policy; exit 3 on violations
licensemap sbom  [flags] [dir]   write an SPDX 2.3 or CycloneDX 1.5 JSON SBOM
licensemap serve [flags] [dir]   open the dashboard on 127.0.0.1 with live rescans
```

Common flags: `-gomodcache` (default `$GOMODCACHE`), `-site-packages`
(default `.venv`, `venv` or `env` in the project), `-dev` (include npm
devDependencies), `-project-license`, `-policy` (default `.licensemap.json`
in the project; `none` to skip). Exit status: 0 ok, 1 error, 2 usage,
3 policy check failed.

The examples below use the demo project in `testdata/demo`: an MIT web app
with Go, npm and Python dependencies and fake license files.

### scan

```console
$ licensemap scan -gomodcache testdata/gomodcache testdata/demo
ECOSYSTEM  PACKAGE                  VERSION   LICENSE              CATEGORY          SOURCE                                     COMPAT
go         example.com/Shapes       v1.0.0    Apache-2.0 OR MIT    permissive        2 license files                            ok
go         example.com/bytepool     v1.1.0    BSD-3-Clause         permissive        LICENSE (key phrase, 100% text match)      ok
go         example.com/ledgerdb/v2  v2.3.1    AGPL-3.0-only        network-copyleft  COPYING (key phrase, 100% text match)      conflict
go         example.com/ringbuf      v0.2.0    MPL-2.0              weak-copyleft     LICENSE (key phrase, 100% text match)      conditional
npm        pdf-forge                0.8.1     GPL-3.0-only         strong-copyleft   package.json license field                 conflict
npm        svg-path-lite            0.4.2     BSD-2-Clause         permissive        LICENSE.txt (key phrase, 100% text match)  ok
pypi       qtbind                   5.15.0    GPL-3.0-only         strong-copyleft   METADATA classifier                        conflict
...

Project ledger-web, license MIT. 27 packages: 17 permissive, 4 weak copyleft, 2 strong copyleft, 1 network copyleft, 3 unknown.
```

`-view tree` prints the dependency tree with the non-compatible branches
marked:

```console
$ licensemap scan -view tree -gomodcache testdata/gomodcache testdata/demo
ledger-web (MIT)
├── go go.mod
│   ├── example.com/Shapes v1.0.0  Apache-2.0 OR MIT
│   ├── example.com/fastjson v1.4.0  MIT
│   │   └── example.com/bytepool v1.1.0  BSD-3-Clause
│   ├── example.com/ledgerdb/v2 v2.3.1  AGPL-3.0-only  [conflict]
│   │   ├── example.com/oldproto v0.1.0  unknown  [excepted]
│   │   └── example.com/termcolor v0.3.0  ISC
...
```

### check

```console
$ licensemap check -gomodcache testdata/gomodcache testdata/demo
SEVERITY  RULE          PACKAGE                            LICENSE            FINDING
error     denied        go/example.com/ledgerdb/v2@v2.3.1  AGPL-3.0-only      AGPL-3.0-only is denied by policy (network-copyleft, SSPL-1.0)
error     incompatible  go/example.com/ledgerdb/v2@v2.3.1  AGPL-3.0-only      incompatible with MIT: users who reach the software over a network must be offered the complete source of the combined work
error     unknown       npm/mystery-utils@0.0.3            unknown            license could not be determined (no license field or license file)
error     incompatible  npm/pdf-forge@0.8.1                GPL-3.0-only       incompatible with MIT: the GPL requires the combined work to be released under the GPL, which the project license does not do
...
warning   conditional   pypi/chardet-mini@4.0.0            LGPL-2.0-or-later  compatible with conditions: library copyleft: link dynamically or allow relinking, and publish changes to the library itself
info      exception     go/example.com/oldproto@v0.1.0     unknown            accepted by policy: Internal module; license confirmed in review LEGAL-1042 (legal.example.com).

27 packages checked against MIT: 6 errors, 4 warnings, 1 exception.
$ echo $?
3
```

The policy file (`.licensemap.json` in the project, or `-policy file`):

```json
{
  "project_license": "MIT",
  "deny": ["network-copyleft", "SSPL-1.0"],
  "allow": [],
  "fail_on_unknown": true,
  "fail_on_conditional": false,
  "exceptions": [
    { "package": "go/example.com/oldproto", "reason": "License confirmed in review." }
  ]
}
```

`allow` and `deny` take SPDX identifiers or categories. A dual license
(`MIT OR GPL-3.0-only`) passes when one choice passes. An exception can pin
the license it was granted for (`"license": "GPL-3.0-only"`) so it lapses
when the dependency relicenses. `-fail-on warning` also fails on conditional
compatibility. In a GitHub Actions job:

```yaml
- run: go install github.com/melisakumral/licensemap/cmd/licensemap@latest
- run: licensemap check -format markdown >> "$GITHUB_STEP_SUMMARY"
```

### sbom

```console
$ licensemap sbom -format cyclonedx -o bom.json -gomodcache testdata/gomodcache testdata/demo
wrote cyclonedx SBOM with 27 packages to bom.json
```

`-format spdx` (default) writes SPDX 2.3 JSON with `DESCRIBES` and
`DEPENDS_ON` relationships and purl external references; `-format cyclonedx`
writes CycloneDX 1.5 JSON with components, license ids or expressions and the
dependency graph. The creation time comes from `-created` or
`SOURCE_DATE_EPOCH`, so builds are reproducible.

### serve

```console
$ licensemap serve -gomodcache testdata/gomodcache testdata/demo
licensemap dashboard: http://127.0.0.1:7979/?token=4f0c...#/overview
```

Six pages: Overview, Dependency tree, Licenses, Compatibility matrix, SBOM
and About, each with a detail drawer per package. The server watches the
manifests, the project license, `node_modules` and the policy file, rescans
on change and pushes the update over server-sent events.

Container demo, published on the host loopback only:

```sh
LICENSEMAP_TOKEN=change-me docker compose -f deploy/docker-compose.yml up --build
```

## How licenses are identified

1. Declared metadata: `license` in package.json (string, object or the
   legacy `licenses` array; `SEE LICENSE IN <file>` is followed),
   `License-Expression`, trove classifiers or a short `License` value in
   Python METADATA. Free-form names such as "Apache 2.0" or "GPLv3+" are
   normalized to SPDX identifiers.
2. License files in the package directory (`LICENSE*`, `LICENCE*`,
   `COPYING*`, `dist-info/licenses/`): an `SPDX-License-Identifier` tag,
   else the first license title or grant phrase in the text, confirmed by
   word-trigram similarity with embedded reference texts. Without a key
   phrase, a similarity of 75% or more is accepted on its own.
3. Nothing found: `unknown`, with the reason.

The compatibility rules cover distribution of a combined work and are a
screening aid, not legal advice.

## Security note

licensemap only reads local files and never connects anywhere. The dashboard
listens on 127.0.0.1 by default and refuses any other address unless
`-allow-remote` is passed. Every API call needs the access token (random
128-bit by default, or `-token` / `LICENSEMAP_TOKEN`), compared in constant
time. See [SECURITY.md](SECURITY.md).

## Development

```sh
make fmt vet lint test
make demo         # dashboard on testdata/demo, token "demo"
make demo-check   # the policy check on the demo (exits 3)
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, Copyright (c) 2026 Melisa. See [LICENSE](LICENSE).
