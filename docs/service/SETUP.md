# Turnable Service Mode Setup &nbsp;·&nbsp; [🇷🇺 RU](SETUP_RU.md)
Service mode provides a management layer for running multiple Turnable server or client instances. It exposes a control protocol over Unix sockets or TCP, allowing you to create, start, stop, and manage instances dynamically without restarting.

## Platform specific guides
- [Windows Service Setup](WINDOWS.md)
- [Linux Service Setup](LINUX.md)

## Key Features
- Run multiple server or client instances from a single service
- Manage instances dynamically via a CLI client or programmatically
- Optional encryption and authentication using ML-KEM-768
- Automatic persistence and instance auto-restart
- Structured logging with real-time streaming
- Unix socket or TCP listeners

## 1. Generate encryption keys (optional)
For a secure setup with authentication, generate ML-KEM-768 keypairs:

```bash
./turnable config keygen
```

You'll get output like:
```
priv_key=whH/S/GPFJ37zGv8n...
pub_key=BWEx0ygunbFJFCrIN...
```

The service will use these for encryption. Generate separate keypairs for the server and for each client that needs access.

## 2. Create service configuration
`./turnable config bootstrap` can create this file interactively, including the keypairs. To write it by hand, create a `service.json` file:

```json
{
  "unix_socket": "/tmp/turnable.sock",
  "listen_addr": "127.0.0.1:9000",
  "pub_key": "BWEx0ygunbFJFCrIN...",
  "priv_key": "whH/S/GPFJ37zGv8n...",
  "allowed_keys": [
    "client_pub_key_1_base64",
    "client_pub_key_2_base64"
  ],
  "readonly_keys": [
    "panel_pub_key_base64"
  ],
  "persist": true
}
```

### Configuration Fields
| Field          | Required | Description                                                        |
|----------------|----------|--------------------------------------------------------------------|
| `unix_socket`  | No       | Path to Unix socket for local clients (e.g., `/tmp/turnable.sock`) |
| `listen_addr`  | No       | TCP address and port (e.g., `127.0.0.1:9000` or `0.0.0.0:9000`)    |
| `pub_key`      | No       | Server's public ML-KEM-768 key for authentication (base64)         |
| `priv_key`     | No       | Server's private ML-KEM-768 key for decryption (base64)            |
| `allowed_keys` | No       | Client public keys with full control (base64)                      |
| `readonly_keys`| No       | Client public keys that may only read: list, get, stats, sessions. Their `get` hides server private keys and client configs, and subscription URLs are cut down to their host. User UUIDs stay visible, they are what stats and sessions are about |
| `persist`      | No       | Save providers and instances to the data directory and restore them on start |

> [!NOTE]
> At least one of `unix_socket` or `listen_addr` must be set. If no keypair is provided, the service runs with no authentication and logs a warning, so anyone who can reach a listener has full control. With a keypair but no `allowed_keys`, any client holding a keypair can connect. Clients prove they own the private key of the public key they present, so a leaked public key alone is not enough.

## 3. Start the service
```bash
./turnable service server -c service.json -p
```

Available flags:
```
-c, --config string   service config JSON file path (default "service.json")
-p, --persist         save instances to the data directory and restore them on start
-V, --verbose         enable verbose debug logging
```

## 4. Connect with the CLI client
In another terminal, start the CLI client:

```bash
./turnable service client --unix /tmp/turnable.sock
```

Or connect via TCP with authentication:
```bash
./turnable service client \
  --address 127.0.0.1:9000 \
  --pub-key client_pub_key_base64 \
  --priv-key client_priv_key_base64
```

Available flags:
```
-u, --unix string        unix socket file path to connect to
-a, --address string     TCP address and port to connect to
-p, --pub-key string     client public ML-KEM-768 key for auth (base64)
-k, --priv-key string    client private ML-KEM-768 key for auth (base64)
-s, --server-key string  service public ML-KEM-768 key to pin (base64)
```

Pass the service's `pub_key` as `--server-key` so the client refuses to talk to anything else. Without it, the client trusts whichever key the service presents.

## 5. Manage instances in the CLI
Once connected to the service, you can use commands. Type `help` for a list of commands.

State is stored in the `service` folder of the data directory, the same one the DNS cache uses. On startup it is set to the first writable of `~/.config/turnable` (only if `~/.config` exists), `~/.turnable` and `./.turnable`, and is changed with `-f data_path=/var/lib/turnable`. If none is writable, a warning is printed and persistence does not work. Providers are always persisted. Instances created with `autostart` set to `true` (the optional last positional argument of `start-server` and `add-client`) are started again on service start, and a failed start or an unexpected stop is retried with a growing delay of 2 to 60 seconds. Instances without `autostart` come back stopped, and so does a client that was added but never started.

| Command | What it does |
|---|---|
| `list` / `get <id>` | `list` returns every instance, a client with its settings, platforms and routes (`ClientDetails`), `get` adds the raw config |
| `stop <id>` | Stops an instance and removes it with its persisted record |
| `stop <id> keep` | Stops an instance but keeps it listed and persisted, it stays stopped after a service restart |
| `restart <id>` | Rebuilds an instance from its stored config and starts it, also works for stopped and failed ones |
| `add-client` / `start-client <id>` | `add-client` saves a client without connecting it (`AddClient`), so nothing is authorized with the platform yet. `start-client` connects it (`StartClient`) and leaves one that is already connected or connecting alone |
| `start-server` / `add-client` options | `--server=<id>` names the server in user access rules (`start-server`, default `main`) or picks the server to connect to (`add-client`). `--platform=<id1,!id2,@,...>` is a client's platform spec: a comma separated list tried in that order, "@" for the rest by priority, "!id" to drop a platform and never try it, IDs missing from the config are skipped. An ID is a key of `servers.<server>.platforms`, or `server/id` for one server only (see [client configuration](../client/CONFIG.md#choosing-a-server-and-platform)). `--force-platform` keeps a client on the first platform forever instead of moving on once it runs out of retries, and `--retries=<n>` overrides every platform's `fallback.retries` for that client. `add-client` requires `--group=<id>`, every client belongs to a group, and `--option=<n or name>` picks the connection when the group is a subscription, see [Subscriptions](../SUBSCRIPTIONS.md). `start-server` answers once the server has tried to start, so a bind or config failure comes back as the error and no instance is left behind |
| `update-instance <id> [name=] [autostart=] [config=] [listen=] [group=] [platform=] [force-platform=] [retries=] [option=<n\|name>] [server=] [provider=]` | Changes an instance, the whole update at once, so a failed request changes nothing. Clients are changed in place, see below. A new `config`, `server` or `provider` restarts a server. `server=<id>` is the server a client connects to, or the server ID in user access rules for a server. `provider=<uuid>` moves a server instance to another provider. `retries=default` drops the override. `group=<id>` moves it to another plain group, `option=<n or name>` switches a subscription member to another connection |
| `groups` / `create-group` / `update-group` / `delete-group` / `refresh-group` | Manage [groups](../SUBSCRIPTIONS.md#service-mode), a subscription is a group of type `subscription` |
| `fetch-subscription <url>` | Shows what a [subscription](../SUBSCRIPTIONS.md) offers without starting anything |
| `vk-accounts` / `vk-reorder <id>...` | Lists the VK accounts in the order they are tried, or moves the listed ones to the front |
| `vk-delete <id>` / `vk-refresh [id...]` | Removes a VK account, or refreshes the listed accounts' cookies now, all of them when none is listed |
| `version` | Prints the version of the service (`GetVersion`). The service also announces its version in the hello it sends on every new connection, before any authentication, and the client prints it when it connects |
| `generate-config <user_uuid> [route_id...] [--server=<id,id>] [--json]` | Builds a client config for a user out of the server instances the service runs, like `turnable config generate` (`GenerateClientConfig`) |
| `keygen` | Generates an ML-KEM-768 key pair (`GenerateKeypair`) |
| `mtu [config\|@file] <base_mtu>` | Prints the MTU left for tunneled traffic (`CalculateMtu`), also for read-only keys |
| `cache-dns` | Warms up the DNS cache (`CacheDns`) |
| `probe <services_file\|@file> [--force]` | Checks which services are reachable from the service host (`Probe`), results are JSON lines. Progress and each finished service are pushed as `ProbeProgress` while it runs, and Ctrl+C cancels it (`CancelRequest`), keeping the partial results. At most 4096 URLs, 256 connections at once and 60 seconds per request |
| `update-provider <uuid> [name=] [config=]` | Renames a provider or reloads it with a new config of the same type |
| `add-route` / `update-route` | Adds or replaces a route: `<provider> <id> <address:port> [socket] [name] [port_hint] [public]` |
| `add-user` / `update-user` | Adds or replaces a user: `<provider> <uuid> [allowed_routes] [disallowed_routes] [server.<id>.allowed=<list>] [server.<id>.disallowed=<list>]`. Unknown route or platform IDs are rejected. Deleting a route also removes it from every user, and a user who loses a route or platform, or is removed by `update-provider`, has their open tunnels closed |
| `flags` | Lists every runtime flag with its type, value, default and description (see [Runtime Flags](../REFERENCE.md#runtime-flags)) |
| `set-flag <key> <value>` | Sets a runtime flag live, fails if the flag is locked (the service always locks `non_interactive` to `true`). With persistence on, flags that differ from their default are saved and come back after a restart, unless the environment or `-f` already changed them |

`delete-instance <id>` does the same as `stop <id>`, and the response of a server instance carries the usage nobody had collected yet. Changes are applied in the order they arrive, while reads and slow requests such as probes and subscription fetches run alongside them, so responses can come back in any order. A request that gets no answer within 30 seconds fails with a timeout and the connection stays usable, since responses carry the ID of their request. A host that fails the handshake 5 times within a minute is blocked for a minute.

### Changing a running client
A connected client stays connected when it gets a new config, server or platform setting and uses it from its next reconnect, `restart <id>` applies it at once. A client that is not connected applies it right away. New listen addresses are reopened without touching the tunnel. Only a different set of routes or connection type restarts a client.

### Events
Every change to an instance is pushed as an `InstanceEvent` carrying the whole `InstanceInfo`, so a UI never has to read it again. This includes clients being added, config updates pushed by their server, and changes of `error` or the active platform. `error` says why a client is reconnecting or why it failed. A `STOPPED` event has `removed` set when the instance is gone.

## 6. Stats and control for panels
Server instances count traffic per user and keep track of live sessions, so a panel does not need to guess:

| Command (`pkg/service` client method) | What it does |
|---|---|
| `stats <id> [collect [ack]]` (`GetStats`, `CollectStats`) | Server totals and every user seen: traffic, live tunnels, connected IPs, last seen. With `collect` it also returns what each user moved since the previous collect and starts counting again, which is what a panel polls to add usage up. With an `ack` token (`CollectStats`), a batch is repeated until the panel sends back its `collect_token`, so a lost response loses nothing |
| `sessions <id>` (`ListSessions`) | Live sessions with their user, route, address and traffic |
| `kick-user <id> <user_uuid>` (`KickUser`) | Closes all sessions and tunnels of a user, they can reconnect unless removed from the provider |
| `kick-session <id> <session_id>` (`KickSession`) | Closes a session with all its tunnels |

Tunnel open and close events are pushed to every connected client as `SessionEvent` (`EventSession` in the Go client). Deleting a user from a provider closes their sessions, and a session never accepts new streams once its user lost the platform or route. Losing a single route closes only the tunnels on it. Traffic is counted from the server's point of view: up is what clients sent into the tunnel, down is what came back.

Usage not yet collected is saved to the data directory every 30 seconds and when the service stops, so a restart keeps it. A hard crash can lose up to 30 seconds.

`stats <id>` on a client instance returns how much local applications sent and received since it was last built, and how many connections are open. Take the difference between two calls for speed. A client is rebuilt, and its counters reset, when it is started or restarted.

Embedding the server directly? `engine.TurnableServer` has the same data as methods: `Stats`, `Users`, `User`, `CollectUsage`, `Sessions`, `KickUser`, `KickSession` and `Subscribe`.

## 7. Custom service clients
> [!NOTE]
> `StartClientRequest` now only takes the `instance_id` of an existing client. Send `AddClientRequest` first, with the fields it used to carry. Responses can arrive out of order, so match them by `request_id`.

For integration with your own tools, you can implement a custom client. See [service.proto](/pkg/service/proto/service.proto), [conn.go](/pkg/service/conn.go) for the handshake and [encryption.go](/pkg/service/encryption.go) for the protocol and encryption specification. The client methods `FetchSubscription`, the group requests (`CreateGroup`, `ListGroups`, `UpdateGroup`, `DeleteGroup`, `RefreshGroup`) with the pushed `GroupEvent`, `ListVkAccounts` and `ReorderVkAccounts` and the pushed `VkAccountEvent` (`EventVkAccount`) are described in [Subscriptions](../SUBSCRIPTIONS.md) and [the VK platform guide](../platforms/VK.md#service-mode). One such tool is `AddVkAccount`, which [the VK platform guide](../platforms/VK.md) documents under `vk.managed_mode`: it lets a custom client push a VK account's session cookie into a running service instead of the interactive login.

## Detailed Configuration
For detailed information about server and client configurations, see:
- [Server Configuration](../server/CONFIG.md)
- [Client Configuration](../client/CONFIG.md)