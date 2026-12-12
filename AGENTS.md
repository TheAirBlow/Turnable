# Turnable
Turnable is a VPN core written in Go. It tunnels TCP and UDP traffic through the TURN servers of platforms like VK and VK Teams. Traffic is authenticated, multiplexed, and spread over many peer connections, and cloaks disguise it on the wire. The same binary runs as a client, a server, or a long-lived service that manages instances.

Start with the [README](README.md) for the big picture and the [reference](docs/REFERENCE.md) for how the layers fit together.

## Building and checking
```bash
go build -o turnable ./cmd
go vet ./...
go test ./...
```

CI runs `golangci-lint` and a format check on every push and PR, so run `gofmt` before you finish. Release builds inject the version with `-ldflags "-X github.com/theairblow/turnable/pkg/version.Version=..."`.

Some tests live behind race and no-race build tags (see the `transport` package). Run `go test -race ./pkg/transport/...` when you touch the transport.

## Project map
| Path | What lives there |
|------|------------------|
| `cmd/` | The cobra CLI. One file per command group: client, server, service, config, probe, mtu, dns, update, subscription. |
| `pkg/config/` | Client, server and service config schemas, validation, generation, and the platform entry type. |
| `pkg/config/providers/` | Where configs come from (raw, JSON, store). |
| `pkg/connection/` | Connection types. `relay` is TURN mode with a Turnable server, `direct` talks straight to a UDP destination. |
| `pkg/platform/` | Platform handlers (`vk`, `vkteams`) and the `turn` helpers. A platform authorizes a session and hands out peers. |
| `pkg/peer/` | A single peer connection and its packet format. |
| `pkg/cloak/` | Packet disguises: `none`, `mask`, `srtp`. |
| `pkg/signal/` | Handshake (ML-KEM-768), session keys, and per-packet authentication (AES-256-GCM). |
| `pkg/transport/` | Multipath transport. Spreads one session over every peer, keeps it ordered, replaces dead peers. |
| `pkg/engine/` | Client and server engines that wire sockets, transport, signaling and platforms together. Also MTU math. |
| `pkg/service/` | Service mode: encrypted management protocol, protobuf definitions in `proto/`, instance control. |
| `pkg/probe/` | Network probing, including STUN. |
| `pkg/common/` | Shared helpers, the generic registry, logging, DNS resolver, JSON patch. |
| `pkg/init/` | Registers every built-in handler and provider. |
| `pkg/flags/` | Runtime flags. |
| `docs/` | User documentation, in English and Russian. |
| `extra/` | Scratch material and reverse-engineering captures. Not part of the product, leave it alone. |

## How extension works
Providers, connection handlers, platforms and cloaks are all registered in typed registries from `pkg/common/registry.go`. Each handler has a string `ID()`. To add one, implement the interface, then register it in [pkg/init/init.go](pkg/init/init.go). Anything that is not registered there does not exist at runtime. Test packages that need the built-ins import `pkg/init` for its side effects.

Platform entries keep platform-specific sections as raw JSON and let the platform handler parse its own part. Follow that shape instead of adding platform fields to the shared config.

## Code style
Write code the next maintainer can read cold. Match the neighbouring files before you invent anything.

### Comments
Comments are scarce and short.

- Every exported and package-level declaration gets a one-line doc comment that starts with the name or a verb and has **no trailing period**.
  ```go
  // Register registers the specified RegistryItem
  func (r *Registry[T]) Register(item T) {
  ```
- Struct fields get a trailing comment, aligned with its neighbours, when the name alone is not enough.
  ```go
  type MTULayer struct {
      Name     string // Layer name
      Overhead int    // Bytes the layer adds
  }
  ```
- Each package has one `// Package x ...` comment, and that one ends with a period.
- A comment says what the code does or guarantees, not how. Explain the why only for a hidden invariant, a required ordering, or a workaround, and keep it to one line.
- Never write history in a comment. No "added", "changed to", "previously", "now". Git keeps that.
- Do not leave TODOs, banners, or comments addressed to the reviewer.
- When you change code, fix or delete the comments it made stale.

### Code
- Use the standard library first. The module already pulls in cobra and a few crypto and networking packages, so check `go.mod` before adding a dependency.
- Reuse helpers from `pkg/common` instead of writing a second copy.
- Log with `log/slog`. Service mode instances include their `client_id` in every log line.
- Wrap errors with context and return them. Do not panic outside of registration-time programmer errors.
- Keep tests next to the code they cover, and prefer the in-memory fakes already in the repo (see `loopbackPlatform` in the engine tests) over real network access.

## Documentation style
Docs are for people setting up a VPN, so they should be short and easy to scan.

- Every English doc has a Russian twin named `*_RU.md` next to it. The two headers link to each other: `· [🇷🇺 RU](SETUP_RU.md)` and `· [🇬🇧 EN](SETUP.md)`. Change both in the same commit and keep their structure identical.
- In the Russian docs, address the reader as "ты", not "вы", and keep the tone informal like the existing files.
- Docs live under `docs/` by audience: `client/`, `server/`, `service/`, `platforms/`, plus the top-level `REFERENCE`. Link to a neighbour instead of repeating it.
- Use `##` for sections and `###` for numbered steps. Put commands in fenced `bash` blocks and config in `json` blocks. Show sample output in a bare block.
- Use tables for lists of options, types and flags. Use GitHub alerts (`> [!NOTE]`, `> [!CAUTION]`) sparingly for real warnings.
- Mermaid diagrams are welcome for flows. Wrap long optional sections in `<details>`.
- When a config key, flag, or command changes, update the matching `CONFIG` doc, the `REFERENCE`, and any setup guide that shows it.
- Link files with readable text, like `[server config](docs/server/CONFIG.md)`, never the raw path as the link text.

## Writing rules for prose
This applies to docs, comments, commit messages and PR text.

- Write like a person. Plain words, active voice, concrete statements. No filler, no hype, no "seamless" or "robust".
- Do not overuse parentheses. If an aside matters, make it a sentence. If it does not, cut it.
- Do not overuse semicolons. Two short sentences beat one long one.
- Use dashes sparingly. A comma or a period almost always reads better.
- Use straight quotes, never curly ones.
- Skip forced lists of three, dramatic one-line closers, and bold used as decoration.

## Commits
Commit subjects follow `type: lowercase summary`, with types like `feat`, `fix`, `impl`, `chore`. CI reads a bump tag at the end of the subject of the latest commit to cut a release.

| Suffix | Effect |
|--------|--------|
| `(patch)` | Bumps the patch version |
| `(minor)` | Bumps the minor version |
| `(major)` | Bumps the major version |
| none | No release, build is tagged with the short commit hash |

Examples from the history: `fix: more lenient full reconnect (patch)`, `feat: probe during whitelists (minor)`.

## Things to leave alone
- `pkg/service/proto/service.pb.go` is generated. Edit `service.proto` and regenerate.
- Do not commit secrets, keys, captures, or local test configs such as `client.txt`, `server.txt` and `test.url` at the repo root.
- The project is mid-rework after changes on the VK side. Config formats change between releases, so note any format change in the docs.
