<p align="center"><img src="assets/banner.svg" alt="findex server" width="100%"></p>

<p align="center"><a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a> <img src="https://img.shields.io/badge/Rust-1.97-b7410e?logo=rust&logoColor=white" alt="Language"> <img src="https://img.shields.io/badge/status-alpha-orange" alt="Status: alpha"> <a href="https://findex-search.github.io"><img src="https://img.shields.io/badge/docs-findex-search.github.io-2563eb" alt="Docs"></a> <img src="https://img.shields.io/badge/AI--assisted-yes-8b5cf6" alt="AI-assisted"></p>

# findex server

The findex Server: Agents sync file Entries to it; the web UI, CLI, MCP and the Everything app search it. Runs WebAssembly Modules.

Part of **[findex](https://github.com/findex-search)**, a self-hosted, multi-device file search: Agents on Windows, Linux and Android report their files to one Server, which you search from a web UI, the CLI, AI assistants (MCP) or the Everything app (works with the Everything app by voidtools).

<details>
<summary><b>Screenshots</b> (demo data)</summary>
<br>

<table>
<tr><td align="center" valign="top"><a href="assets/screenshots/search-light.png"><img src="assets/screenshots/search-light.png" alt="Search" width="100%"></a><br><b>Search</b><br><sub>Instant results across all Devices (light theme)</sub></td><td align="center" valign="top"><a href="assets/screenshots/search-dark.png"><img src="assets/screenshots/search-dark.png" alt="Dark theme" width="100%"></a><br><b>Dark theme</b><br><sub>Follows the system colour scheme</sub></td><td align="center" valign="top"><a href="assets/screenshots/modules.png"><img src="assets/screenshots/modules.png" alt="Modules" width="100%"></a><br><b>Modules</b><br><sub>Admins approve each Module's permissions</sub></td></tr>
</table>

</details>

## Run it

```sh
docker build -f docker/core.Dockerfile -t findex-core .
docker build -t findex-web https://github.com/findex-search/findex-webui.git
docker compose -f docker/compose.yaml up -d
docker compose -f docker/compose.yaml exec -T findex-core findex-server add-user alex --admin <<< 'a long password'
```

Then enroll a Device (`findex-server enroll alex laptop wss://findex.example/api/v1/sync`) and
run the [Agent](https://github.com/findex-search/findex-agent) or the
[Android app](https://github.com/findex-search/findex-android) with the code. Unraid templates
are in [`unraid/`](unraid). Full guide: [operations](https://findex-search.github.io/operations).

The image ships the first-party Modules ([compat-etp](https://github.com/findex-search/findex-module-compat-etp),
[compat-mcp](https://github.com/findex-search/findex-module-compat-mcp)) as files; nothing runs
until an admin enables a Module and approves its permissions.

## Build from source

```sh
scripts/build-modules.sh   # test Module for the host tests (wasm32-wasip2)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Docs

Architecture, glossary, threat model and operations: **https://findex-search.github.io**

> [!NOTE]
> **AI disclosure.** findex is written largely by AI coding agents (Claude, Codex) under the
> direction and review of a human maintainer. Every change goes through strict lints, tests and
> independent AI audits before release, but read the code and keep backups before you trust it
> with your data.

## License

MIT. See [LICENSE](LICENSE).
