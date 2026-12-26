# Contributing to CopperHound

Thanks for helping. Bug reports, finding ideas, docs fixes and code are all welcome.

## Reporting

- **Bugs and feature ideas:** open an issue. The templates ask for what we need.
- **Security problems:** report them privately, never in a public issue. See [SECURITY.md](SECURITY.md).
- **Never attach real collector data.** SharpHound and AzureHound output describes a real network.
  Reproduce with fabricated data instead: `python scripts/demo_data.py demo/` or
  `copperhound synth`.

## Building

You need Rust (stable) and Node.js 24 or later.

```sh
(cd web && npm ci && npm run build)  # web UI: web/dist, built into the server
cargo build --release                # server and CLI: target/release/copperhound
cargo run --release -- serve         # http://127.0.0.1:8080, data in ./data
```

`npm run dev:mock` in `web/` runs the UI against a mock API, no server needed.

## Before you open a pull request

Run what CI runs:

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd web && npm run lint && npm run build && npm audit --omit=dev --audit-level=high)
```

CI also runs these; do so yourself when you touch what they check:

```sh
cargo deny check                       # dependencies (cargo install cargo-deny)
cargo +1.89 check --workspace --locked # the oldest Rust we support
bash scripts/chart-check.sh            # Helm chart (needs Docker)
docker build -t copperhound:ci .       # container image
```

- Keep pull requests focused: one fix or feature each.
- Add a test for a bug fix or a new finding, edge or query. Fabricated data only.
- Analysis changes must keep results identical unless the change is the point; the golden
  accuracy test (`COPPERHOUND_UPDATE_GOLDEN=1` to refresh it on purpose) catches drift.
- API changes: update [docs/API.md](docs/API.md) and regenerate `docs/openapi.json` with
  `UPDATE_OPENAPI=1 cargo test -p ch-server --lib openapi`.
- User-visible changes: add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) and
  update the user guide if a screen changes.

## Good first contributions

- New prebuilt queries (`crates/query/src/library.rs`), each with a short description.
- Docs: anything that confused you is worth fixing.
- Issues labelled `good first issue`.

## License

By contributing you agree that your contribution is licensed under the
[Apache-2.0 license](LICENSE), like the rest of the project.

Please follow the [code of conduct](CODE_OF_CONDUCT.md).
