# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please open a private security advisory on GitHub
(Security tab, "Report a vulnerability") instead of a public issue. Include
the version, the steps to reproduce and the impact you observed. You will get
a reply within a week.

## Design notes

- licensemap reads local files only. It never downloads packages, license
  texts or metadata.
- License files are read up to 512 KiB each; manifests are parsed with the
  standard library.
- `licensemap serve` listens on 127.0.0.1 by default and refuses any other
  address unless `-allow-remote` is given.
- Every API request needs the access token (header `X-Licensemap-Token`,
  `Authorization: Bearer`, or the `token` query parameter used by the event
  stream and download links). Tokens are compared in constant time. A random
  128-bit token is created when none is given.
- The dashboard is read-only apart from triggering a rescan.
- Responses carry `Cache-Control: no-cache`, a restrictive
  Content-Security-Policy and `X-Frame-Options: DENY`.
