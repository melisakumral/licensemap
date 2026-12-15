# Architecture

licensemap is a single Go binary with no third-party dependencies and no
network access. Each package has one job, and the dependencies point one
way: from the commands down to the license catalog.

```mermaid
flowchart TD
    CLI["cmd/licensemap<br/>scan · check · sbom · serve"]
    MF["internal/manifest<br/>go.mod · package.json · requirements.txt · METADATA"]
    SC["internal/scan<br/>module cache · node_modules · site-packages"]
    DT["internal/detect<br/>SPDX tag · key phrase · trigram similarity"]
    SP["internal/spdx<br/>catalog · aliases · expressions · classifiers"]
    CO["internal/compat<br/>pairwise rules · category matrix"]
    PO["internal/policy<br/>allow · deny · exceptions · findings"]
    SB["internal/sbom<br/>SPDX 2.3 · CycloneDX 1.5"]
    RE["internal/report<br/>table · json · markdown · tree"]
    SV["internal/server<br/>HTTP · SSE · token guard · embedded UI"]

    CLI --> SC --> MF
    SC --> DT --> SP
    CLI --> PO --> CO --> SP
    PO --> SC
    CLI --> SB --> SC
    CLI --> RE --> PO
    CLI --> SV --> PO
    SV --> SB
    SV --> RE
```

## Manifests (`internal/manifest`)

Pure parsers, no file system access:

- `ParseGoMod` reads `module`, `require` (single lines and blocks, with the
  `// indirect` marker) and `replace`; other directives are skipped.
- `ParsePackageJSON` accepts the license as a string, an object
  (`{"type": "MIT"}`) or the legacy `licenses` array (joined with `OR`), and
  lists `dependencies`, `optionalDependencies` and, on request,
  `devDependencies`.
- `ParseRequirements` follows `-r` includes, skips pip options, editable
  installs and URLs, strips environment markers and extras, and records
  pinned versions.
- `ParseMetadata` reads the header block of a `*.dist-info/METADATA` file:
  `License-Expression`, `License`, `Classifier`, `License-File` and
  unconditional `Requires-Dist` entries.

## Finding the installed code (`internal/scan`)

| Ecosystem | Where licensemap looks | Edges of the tree |
|---|---|---|
| Go | local `replace` directory, `vendor/<path>`, then `$GOMODCACHE/<escaped path>@<version>` | each dependency's own `go.mod` (or the `.mod` file in the download cache), mapped to the version the main module selected |
| npm | `node_modules/<name>` next to the requiring package, then up the tree, as Node resolves | each installed `package.json` |
| Python | `.venv`, `venv` or `env` site-packages (Unix or Windows layout), or `-site-packages` | `Requires-Dist` without an `extra` marker |

A package whose code is not on disk is still listed, with license
`unknown` and a source that says why ("not installed in node_modules").

The license of a package comes from, in order: an explicit
`SEE LICENSE IN <file>`, the declared field (`license`,
`License-Expression`, trove classifiers, a short `License` value), then the
license files in its directory. Several license files with different
licenses (`LICENSE-MIT`, `LICENSE-APACHE`) become an `OR` expression.

## Reading license text (`internal/detect`)

1. An `SPDX-License-Identifier:` line wins outright (confidence 1.0).
2. The text is normalized: copyright holder lines dropped, spelling variants
   folded, punctuation removed, whitespace collapsed.
3. Title and grant phrases ("gnu affero general public license",
   "permission is hereby granted free of charge ...") are searched; the
   one that occurs first wins, because license texts mention other
   licenses (the MPL names the GPL, the GPL names the AGPL). A resolver
   reads the version after the title and tells BSD-2 from BSD-3, ISC from
   0BSD, and a short "or any later version" notice from a full license.
4. The guess is confirmed by containment of word trigrams: the share of
   the embedded reference text's trigrams found in the file. With no key
   phrase, a reference match of at least 75% is accepted on its own.

## Compatibility (`internal/compat`)

`Check(project, dependency)` evaluates both as SPDX expressions: a choice
(`OR`) takes the best option and records which one, a combination (`AND`)
the worst part. Leaf rules, for a distributed work:

- permissive into anything: ok (except Apache-2.0 into GPL-2.0-only);
- weak copyleft into permissive or closed source: conditional; into GPL:
  ok, except EPL/CDDL and LGPL versions with no common GPL version;
- strong copyleft into permissive or weak copyleft: conflict; between GPL
  versions: ok only with a common version;
- network copyleft: ok into AGPL, conditional into GPLv3 (section 13),
  conflict elsewhere; SSPL conflicts with everything.

The category matrix applies the same rules to one representative license
per category.

## Policy (`internal/policy`)

A JSON file (`.licensemap.json` by default) with `project_license`,
`allow`, `deny` (identifiers or categories), `fail_on_unknown`,
`fail_on_conditional` and `exceptions`. Unknown fields are rejected so a
typo cannot weaken the policy. `Evaluate` returns findings with a severity,
the rule and the dependency path; `licensemap check` exits with status 3 when
there are errors (or warnings with `-fail-on warning`).

## SBOM (`internal/sbom`)

Both writers use `encoding/json` with fixed field order and a creation time
taken from `-created`, `SOURCE_DATE_EPOCH` or the scan, so the same project
produces the same document. SPDX licenses that are not on the SPDX list
become `NOASSERTION`; CycloneDX uses `license.id`, `license.name` or
`expression` as appropriate. The SPDX namespace and the CycloneDX serial
number derive from a hash of the package set.

## Dashboard (`internal/server`)

`serve` binds to 127.0.0.1 unless `-allow-remote` is given. The UI is plain
HTML, CSS and JavaScript embedded with `go:embed`. Every `/api/*` route
passes a constant-time token check. The server polls the manifests, the
project LICENSE, `node_modules` and the policy file every two seconds,
rescans on change and pushes a `state` event over SSE; the page then
refetches `/api/state`. A failed rescan keeps the last good result and
shows the error.
