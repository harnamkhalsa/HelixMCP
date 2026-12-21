## Summary
- Briefly describe what this PR changes and why.

## Checklist
- [ ] `go.mod` retains **zero** external Go dependencies (`CGO_ENABLED=0` pure stdlib).
- [ ] `go vet ./...` and `go test -race ./...` pass locally.
- [ ] Cross-compiles cleanly for `linux/amd64`, `darwin/arm64`, and `windows/amd64`.
- [ ] Security invariants preserved (realpath jail, sensitive-file blocklist, loopback-only UI gate).
