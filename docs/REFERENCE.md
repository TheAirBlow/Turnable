# Turnable Reference &nbsp;·&nbsp; [🇷🇺 RU](REFERENCE_RU.md)
## Connection Types
| Type     | Mode   | Description                                              |
|----------|--------|----------------------------------------------------------|
| `relay`  | TURN   | Tunnels through the platform's TURN servers to a Turnable server. Default. |
| `direct` | Direct | Tunnels to a UDP destination, with no server. Not recommended. |

`type: sfu` in a platform section tunnels through the platform's SFU instead, see the [VK](platforms/VK.md#sfu-mode) and [VK Teams](platforms/VKTEAMS.md#sfu-mode) guides.

## Recommended Setup
| Setting    | Value                                              |
|------------|----------------------------------------------------|
| Platform   | VK Teams, or VK if you have accounts.              |
| Connection | TURN mode, the proven one. SFU mode is new.        |
| Cloak      | `srtp`, so peers look like WebRTC video.           |
| Peers      | 10-20 per session, set with `turn.peers`.          |

VK provides two TURN servers with 10 connections per IP each, and caps each peer at about 200 KB/s. That makes 20 peers the ceiling.

## Layers
| Layer     | Description                                                        |
|-----------|--------------------------------------------------------------------|
| Socket    | Local TCP and UDP listeners. Connections without a session are closed. |
| Transport | Spreads one session over every peer connection and keeps it in order. |
| Signaling | Handshake, authorization and authentication of every packet. |
| Cloak     | Disguises the packets of each peer connection.                     |
| Platform  | Authorizes with the platform and hands out peer connections.       |

Every peer first exchanges ML-KEM-768 keys with the server, which gives it its own authenticated channel. Authorization, joining and resuming a session happen only over that channel. Every packet carries an AES-256-GCM tag. Contents are not encrypted, a cloak hides them. The transport estimates each peer's delivery rate and round-trip time, sends each packet where it will arrive earliest, and resends lost stream data on the best peer at the moment. Out-of-order datagrams wait briefly for the missing ones, so tunneled TCP does not see path reordering. A peer that stops answering is dropped and replaced.

## Cloaks
| Cloak  | Description                                          |
|--------|------------------------------------------------------|
| `none` | No masking.                                          |
| `mask` | XORs each packet with a fixed key. Hides headers, not contents. |
| `srtp` | **Recommended.** DTLS-SRTP handshake, then WebRTC video SRTP. 22 bytes per packet. |

`mask` keeps the protocol magic and headers from showing as plaintext, but anyone who knows the key reads everything. `srtp` frames each packet as a VP8 video packet: a 12 byte RTP header, the payload masked with SRTP's AES-CM keystream, and a 10 byte HMAC-SHA1-80 tag. Payload type is 100 at 30 fps.

## Socket Types
| Socket | Description                                                                                             |
|--------|---------------------------------------------------------------------------------------------------------|
| `tcp`  | [TCP](https://en.wikipedia.org/wiki/Transmission_Control_Protocol) connection (for VLESS, Trojan, etc.) |
| `udp`  | [UDP](https://en.wikipedia.org/wiki/User_Datagram_Protocol) connection (for WireGuard, Hysteria, etc.)  |

## MTU
Each layer adds bytes to every packet, so a UDP route carries datagrams somewhat smaller than the link MTU. Larger datagrams are dropped. To see the limit for a config:
```bash
./turnable config mtu [client_config] <base_mtu>
```

It prints each layer's overhead, the largest datagram that fits, and the WireGuard MTU to set on the tunnel interface. Without a config, a TURN platform with no cloak is assumed. With a 1500 byte link that comes to 1390 byte datagrams and a WireGuard MTU of 1358. The `link_mtu` flag tells peers the MTU of the network path they run on.

## Commands
| Command                              | Description                                                  |
|--------------------------------------|--------------------------------------------------------------|
| `server`                             | Runs a server. Flags: `-c`, `-V`.                            |
| `client [config]`                    | Runs a client. Flags: `-l`, `-s`, `-p`, `-r`, `-i`, `-V`.     |
| `service server` / `service client`  | Runs the management service or connects to it.               |
| `config generate <uuid> [routes...]` | Generates a client config for a user.                        |
| `config keygen`                      | Generates an ML-KEM-768 key pair.                            |
| `config direct <id> <gateway>`       | Generates a direct mode client config.                       |
| `config bootstrap [-o file]`         | Creates a server or service config interactively.            |
| `config mtu [config] <base_mtu>`     | Prints per-layer overhead and the MTU left for tunneling.    |
| `platform vk login`                  | Manages VK accounts. Also `accounts`, `delete`, `refresh`.   |
| `probe <file>`                       | Checks which services are reachable under whitelists.        |
| `cache-dns`                          | Resolves every configured host now, warming the DNS cache.   |
| `update [--force] [--clean]`         | Updates the binary or removes leftover update files.         |
| `flags`                              | Lists runtime flags with their type, value and description.  |

`client` accepts a `turnable://` URL, a [subscription](SUBSCRIPTIONS.md) URL, a JSON file or a file holding a URL. `--server list` and `--platform list` print the available choices. `probe` takes one service per line as `<name> <url...>`, or a `turn:` UDP check or a `tcp:` connect check.

## Session Recovery
When every peer connection of a relay session dies, the server keeps the session and its open TCP and UDP connections for the server's `grace` time (default 1 minute). The client keeps its side. After 15 seconds without a peer the client authorizes with the platform again and rejoins the same session with a new peer, proving it holds the session's secret over its own encrypted channel. Local connections carry on where they stopped, and data written in the meantime waits in the send buffers. A secondary peer can rejoin at any point during the grace time. If the server no longer holds the session (the grace time ran out or it restarted), it says so at once, and the client starts a new session and open connections are closed.

When a TURN server rejects the credentials, for example with `Allocation Quota Reached`, the client authorizes again and new peers use the fresh ones. The session and its connections stay up. This happens at most once every 5 minutes.

## Signaling-Only Platforms
A platform entry with `signaling_only` set never carries traffic. When another platform cannot finish its own signaling (for example, it needs a call made for this user), the client relays that platform's handshake to the server through another entry of the same server, then connects through the original platform with the server's answer. Any other entry can carry the handshake. The client tries `signaling_only` entries first, then the rest, each group by `priority` with ties shuffled when `fallback.randomize_order` is set. SFU platforms use it when their buffer call is out of reach.

## Config Updates
Along with its authorization, a relay client sends the server a hash of its server entry and routes. When the hash differs from what the server would generate for that user, the server sends the updated config over the control channel right after the handshake, and sends another whenever the user's config changes while they are connected (the server checks every 15 seconds). The client applies it at once: platform, gateway and cloak changes take effect from the next reconnect or platform switch, while a route whose socket or port hint changed gets its local listener reopened, on the address `listen` gave for it. Routes that are gone or that the user lost are left out of the update, and connections to them are refused. In service mode the instance's stored config is overwritten too, in the form it was given (`turnable://` URL or JSON), so it stays current even when the [subscription](SUBSCRIPTIONS.md) URL is unreachable, and an `UPDATED` event follows. The set of routes never changes this way, and servers without this feature are simply not synced.

## Runtime Flags
Runtime flags are strongly typed switches read by name (e.g. `vk.managed_mode`), independent of the JSON config. They can come from three places, lowest priority first:
- the flag's own default;
- its environment variable, the key uppercased with every `.` turned into `_` (so `vk.managed_mode` reads `VK_MANAGED_MODE`);
- `-f`/`--flag` on any `turnable` command, as `key=value`, comma-separated for several: `./turnable client -f vk.managed_mode=1,quit_after_auth=1,non_interactive`. A key with no `=` is treated as `=1` (true). `1` and `true` (also `0` and `false`) are interchangeable for bool flags.

`./turnable flags` prints every flag with its type, current value, default and description. In service mode, flags can also be read and changed live through the `flags` and `set-flag` commands (see [service setup](service/SETUP.md)); the service forces `non_interactive` to `true` and locks it, so it cannot be set back from either side.

| Flag              | Type | Description                                                                 |
|-------------------|------|------------------------------------------------------------------------------|
| `non_interactive` | bool | Disable interactive prompts (always `true` and locked in service mode).    |
| `logging.min_level` | string | Minimum log level: `debug`, `info` (default), `warn` or `error`. Changes apply at once, also through `set-flag` in service mode. `-V` sets it to `debug`. |
| `quit_after_auth` | bool | Disconnect gracefully as soon as platform authorization succeeds. The client stops, and in service mode the instance is left stopped. |
| `link_mtu`        | int  | MTU of the network path to TURN servers and gateways (default `1500`).      |
| `data_path`       | string | Directory for the DNS cache, service state and VK accounts. |
| `http_proxy`      | string | Proxy for every HTTP(S) request the project makes: VK and VK Teams requests, subscriptions, update checks and the connectivity check. Schemes `http`, `https`, `socks5` and `socks5h`, for example `socks5://user:pass@127.0.0.1:1080`. The proxy from the environment (`HTTPS_PROXY`, `ALL_PROXY`) is used while it is empty. TURN and tunnel traffic never goes through it, and `probe` talks to servers directly. |
| `http_proxy_insecure` | bool | Skip TLS certificate verification while `http_proxy` is set, for a proxy that intercepts TLS. Off by default. |

> [!NOTE]
> `http_proxy` replaces `vk.proxy`. It no longer turns off TLS verification by itself, set `http_proxy_insecure` for that.

Platform-specific flags are listed in the [VK guide](platforms/VK.md#runtime-flags). The [VK Teams guide](platforms/VKTEAMS.md) has none.