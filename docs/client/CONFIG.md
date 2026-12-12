# Turnable Client Configuration &nbsp;·&nbsp; [🇷🇺 RU](CONFIG_RU.md)
Turnable client configs come in two formats: JSON and URL. They hold exactly the same data. A URL is just the JSON, minified, compressed and base64-encoded.

## JSON Format
A typical relay mode config looks like this:

```json
{
  "servers": {
    "main": {
      "platforms": {
        "vk-turn": {
          "platform": "vk.com",
          "vk": {
            "type": "turn",
            "call_id": "123456789"
          },
          "turn": {
            "peers": 5
          },
          "encryption": "handshake",
          "name": "VK TURN",
          "priority": 10
        },
        "vk-sfu": {
          "platform": "vk.com",
          "vk": {
            "type": "sfu",
            "call_id": "123456789",
            "username": "Zalupkin"
          },
          "name": "VK SFU"
        }
      },
      "pub_key": "AAAA+Db4QW...",
      "gateway": "203.0.113.45:56000",
      "proto": "dtls",
      "cloak": "none",
      "fallback": {
        "retries": -1,
        "randomize_order": false
      }
    }
  },
  "uuid": "550e8400-e29b-41d4-a716-446655440000",
  "routes": {
    "https": {
      "socket": "tcp",
      "port_hint": 8001,
      "name": "HTTPS Server"
    }
  },
  "name": "HTTPS Server"
}
```

## URL Format
```
turnable://<base64url blob>
```

The blob is the JSON above without indentation, deflate-compressed and encoded as unpadded base64url. Use `./turnable config generate` to get one, or the service's `convert` command to switch between the formats.

## Choosing a Server and Platform
A config can offer several servers, and every server can offer several platforms (ways of reaching it). The client always picks one on its own, whether run interactively or not, and `--server` narrows it to one server.

Without `--platform`, every platform of the matching server(s) is a candidate, ordered by `priority` (highest first); platforms tied on priority come in their declaration order in the JSON, or randomly when the server sets `fallback.randomize_order` (see [Server Fields](#server-fields)).

`--platform` (or `platform_id` in service mode) takes a comma-separated list of platform entry IDs and tries only those, in the exact order given - nothing else is ever tried. Write `@` as one of the list's entries to splice in "every other matching platform, ordered by priority" at that point:
- `--platform id1` only ever tries `id1`.
- `--platform id1,id2` tries `id1` then `id2`, and loops back to `id1` once both have run out of retries (see below).
- `--platform id1,@` tries `id1` first, then every other platform by priority - forcing `id1` ahead of the rest.
- `--platform @,id1` tries every other platform by priority first, then `id1` last - forcing it behind the rest.
- `--platform @` alone is the same as leaving `--platform` out.

`--platform list` prints every server and platform the config offers instead of connecting.

### Retrying and Switching Platforms
Each platform's effective `fallback.retries` (from its server, see [Server Fields](#server-fields)) bounds how many times the client retries a failing connection on it before moving to the next platform in the order described above:
- `-1` retries forever on the same platform.
- `0` or higher moves to the next platform in the order as soon as that many retries run out, looping back to the first one once every platform in the order has had a turn.

`turnable client` exposes two overrides:
- `--force-platform` keeps the client on whichever platform it first picked forever, instead of moving to the next one.
- `--retries <n>` replaces every platform's configured `fallback.retries` for this run.

Service mode exposes the same two as `force_platform` and `retries` when starting a client instance.

## Configuration Fields
### Common Fields
| Field     | Type   | Required | Description                                                                 |
|-----------|--------|----------|-----------------------------------------------------------------------------|
| `type`    | string | No       | Connection type: `relay` (default) or `direct`                              |
| `servers` | object | Yes      | Servers to connect to by ID                                                 |
| `uuid`    | string | Yes      | Your unique user identifier                                                 |
| `routes`  | object | Yes      | Routes to tunnel through by ID. Their order in a session is alphabetical    |
| `name`    | string | No       | Display name for this configuration                                         |

### Server Fields
| Field       | Type   | Required | Description                                                          |
|-------------|--------|----------|----------------------------------------------------------------------|
| `platforms` | object | Yes      | Platform entries by ID, in declaration order, see below              |
| `gateway`   | string | Yes      | Server gateway address (IP:port)                                     |
| `proto`     | string | Relay    | Protocol (see [Protocols](../REFERENCE.md))                          |
| `pub_key`   | string | Relay    | Server's public key (base64 encoded, ML-KEM-768 format)              |
| `cloak`     | string | No       | Traffic obfuscation method (currently only `none`)                   |
| `mask`      | string | No       | Outer encryption masking with `mpath`, `on` by default or `off`      |
| `fallback`  | object | No       | `retries`: failed attempts on one platform before moving to the next, `-1` retries forever (default `0`). `randomize_order`: break same-priority ties randomly instead of by declaration order (default `false`). See [Retrying and Switching Platforms](#retrying-and-switching-platforms) |

### Platform Entry Fields
| Field        | Type   | Required | Description                                                                          |
|--------------|--------|----------|--------------------------------------------------------------------------------------|
| `platform`   | string | Yes      | Platform ID (e.g., `vk.com`)                                                         |
| `encryption` | string | Legacy   | Encryption mode (see [Encryption Modes](../REFERENCE.md)). Required for legacy transports |
| `name`       | string | No       | Display name for this entry                                                          |
| `priority`   | integer | No      | Preference among this server's entries when none is forced by `--platform`; higher wins, ties broken by declaration order or `fallback.randomize_order` (default `0`) |
| `turn`       | object | No       | `peers`: number of peer connections (minimum 1, default 1)                           |
| *platform*   | object | Yes      | The platform's own section, named after it. See the [platform guides](../platforms/VK.md) |

### Route Fields
| Field       | Type    | Description                                                                                |
|-------------|---------|--------------------------------------------------------------------------------------------|
| `socket`    | string  | Socket type: `tcp` or `udp` (see [Socket Types](../REFERENCE.md))                          |
| `transport` | string  | Transport protocol: `mpath` (default), `kcp`, `sctp`, or `none` (see [Transports](../REFERENCE.md)) |
| `port_hint` | integer | Local port to listen on for this route. Duplicates are moved to the next free port         |
| `name`      | string  | Display name for this route                                                                |

### Direct Mode
Direct mode needs a single server with a single platform entry, `uuid` set to `INSECURE-DIRECT-RELAY`, and one route with `socket` `udp` and `transport` `none`. The server only needs `platforms` and `gateway`. Generate one with:
```bash
./turnable config direct <platform-id> <call-id> <gateway-addr>
```

## Configuration Generation
To generate a client config from the server side, run the following command:
```bash
./turnable config generate <user-uuid> [route-id1 route-id2 ...]
```

The config covers every server and platform the user can access. Without route IDs it includes every route the user can access. All routes of a config must use the same session type, so either only `mpath` routes or only routes with legacy transports.

Available flags:
```
-c, --config string   server config JSON file path (default "config.json")
-s, --server string   only include this server (repeatable)
-j, --json            output config in json format
```

The generated config is everything you need to provide to your users.
