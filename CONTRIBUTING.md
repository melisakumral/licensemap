# Contributing

Thanks for taking the time to improve licensemap.

## Development

licensemap uses only the Go standard library. You need Go 1.25 or newer and,
for linting, golangci-lint v2.

```sh
make fmt vet lint test   # or the individual go commands
make demo                # dashboard on the demo project, token "demo"
make demo-check          # the policy check; exits 3 on the demo
```

The dashboard lives in `internal/server/ui` as plain HTML, CSS and
JavaScript. There is no build step: edit, rebuild the binary, reload.

## Guidelines

- Keep commits small and focused; use Conventional Commit messages
  (`feat(detect): ...`, `fix(ui): ...`, `test(policy): ...`).
- Add a test with every behaviour change.
- New licenses go in `internal/spdx/catalog.go`; add common spellings to
  `alias.go` and, when the text is distinctive, a reference text in
  `internal/detect/templates`.
- Compatibility rules live in `internal/compat/compat.go`; add the pair to
  `compat_test.go` and explain the rule in the reason string.
- licensemap never touches the network. Keep it that way.
- Do not add third-party dependencies.
