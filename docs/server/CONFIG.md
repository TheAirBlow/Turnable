# Turnable Server Configuration &nbsp;·&nbsp; [🇷🇺 RU](CONFIG_RU.md)
Server configuration uses a single JSON file that contains multiple servers and providers. Each server can offer several platforms and uses one provider.

## Basic Structure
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
          "public": true,
          "encryption": "handshake",
          "name": "VK TURN",
          "priority": 10
        },
        "vk-sfu": {
          "platform": "vk.com",
          "vk": {
            "type": "sfu",
            "call_id": "123456789"
          },
          "name": "VK SFU"
        }
      },
      "pub_key": "BWEx0ygunbFJFCrIN...",
      "priv_key": "whH/S/GPFJ37zGv8n...",
      "listen_addr": "0.0.0.0:56000",
      "gateway": "203.0.113.45",
      "provider": "provider_main",
      "proto": "dtls",
      "cloak": "none",
      "public": true,
      "fallback": {
        "retries": -1,
        "randomize_order": false
      }
    }
  },
  "providers": {
    "provider_main": {
      "type": "raw",
      "routes": {
        "https": {
          "target": "127.0.0.1:443",
          "socket": "tcp",
          "port_hint": 8001,
          "name": {
            "singular": "HTTPS Server",
            "multiple": {
              "strategy": "concat",
              "delimiter": ", ",
              "priority": 10
            }
          },
          "public": false
        }
      },
      "users": {
        "550e8400-e29b-41d4-a716-446655440000": {
          "routes": {
            "allowed": ["https"],
            "overrides": {
              "https": { "port_hint": 6767 }
            }
          },
          "servers": {
            "main": {
              "allowed": ["vk-sfu"],
              "disallowed": [],
              "overrides": {
                "vk-turn": { "turn": { "peers": 10 } }
              }
            }
          }
        }
      }
    }
  }
}
```

## Access Rules
Servers, platform entries and routes all follow the same rules for a user:
- **Public** items (`"public": true`) are available to everyone without being listed.
- **Allowed** items are available to that user even when they are not public.
- **Disallowed** items are never available to that user, even when they are public or allowed.

A server is reachable by a user when it is public or the user has an entry for it under `servers`. Within it, the user's `allowed` and `disallowed` lists apply to platform entries.

## Server Configuration Fields
| Field         | Type    | Required | Description                                                                                  |
|---------------|---------|----------|----------------------------------------------------------------------------------------------|
| `type`        | string  | No       | Connection type: `relay` (default, the only type supported)                                  |
| `platforms`   | object  | Yes      | Platform entries by ID, see below                                                            |
| `pub_key`     | string  | Yes      | Public key for encryption (base64, ML-KEM-768 format)                                        |
| `priv_key`    | string  | Yes      | Private key matching the public key (base64, ML-KEM-768 format)                              |
| `listen_addr` | string  | Yes      | Address to listen on (IP:port), usually `0.0.0.0:port`                                       |
| `gateway`     | string  | TURN     | Public IP or hostname clients connect to. The port defaults to the one in `listen_addr`. Required when any platform entry relays through TURN |
| `provider`    | string  | Yes      | Provider ID to use for this server                                                           |
| `proto`       | string  | No       | Protocol (see [Protocols](../REFERENCE.md); defaults to `none`)                              |
| `cloak`       | string  | No       | Traffic obfuscation method (currently only `none`)                                           |
| `public`      | boolean | No       | Available to all users without being listed for them                                         |
| `fallback`    | object  | No       | Default platform retry and fallback behavior handed to clients through generated configs, `{retries, randomize_order}` (see [client configuration](../client/CONFIG.md#retrying-and-switching-platforms)) |

### Platform Entries
| Field        | Type    | Required | Description                                                                          |
|--------------|---------|----------|--------------------------------------------------------------------------------------|
| `platform`   | string  | Yes      | Platform ID (e.g., `vk.com`)                                                         |
| `public`     | boolean | No       | Available to all users without being listed for them                                 |
| `encryption` | string  | No       | Encryption mode for legacy transports (see [Encryption Modes](../REFERENCE.md); defaults to `handshake`) |
| `name`       | string  | No       | Display name for generated client configs                                            |
| `priority`   | integer | No       | Preference among a server's entries when the client isn't forcing one via `--platform`; higher wins, ties broken by declaration order or `fallback.randomize_order` (defaults to `0`) |
| `turn`       | object  | No       | `peers`: number of peer connections per session (default 1)                          |
| *platform*   | object  | Yes      | The platform's own section, named after it. See the [platform guides](../platforms/VK.md) |

## Provider Types
### Raw Provider
Users and routes are embedded directly in the config file:
```json
{
  "providers": {
    "provider_main": {
      "type": "raw",
      "routes": {},
      "users": {}
    }
  }
}
```

### JSON Provider
Users and routes are read from external files:
```json
{
  "providers": {
    "provider_file": {
      "type": "json",
      "path": "/path/to/provider.json"
    }
  }
}
```

The `provider.json` file has the same structure as the raw provider's routes and users.

## Routes
Routes are keyed by their ID. Each one describes a destination that clients can tunnel to:

| Field        | Type    | Required | Description                                                                           |
|--------------|---------|----------|---------------------------------------------------------------------------------------|
| `target`     | string  | Yes      | Destination IP address and port (`IP:port`)                                           |
| `socket`     | string  | Yes      | Socket type: `tcp` or `udp` (see [Socket Types](../REFERENCE.md))                     |
| `transport`  | string  | No       | Transport protocol (see [Transports](../REFERENCE.md); defaults to `mpath` if omitted) |
| `port_hint`  | integer | No       | Local port suggested to clients for this route, written into generated configs        |
| `name`       | string or object | No | Display name, see below                                                         |
| `public`     | boolean | No       | Available to all users without being listed for them                                  |

> [!NOTE]
> `mpath` is recommended for all routes. Otherwise, TCP routes must use `kcp` or `sctp`, and UDP should use `none`.

### Route Names
A plain string is the name used whenever the route is alone in a config. The object form adds rules for configs that hold several routes:

| Field                   | Description                                                                                         |
|-------------------------|-----------------------------------------------------------------------------------------------------|
| `singular`              | Name used when a config holds only this route                                                       |
| `multiple.strategy`     | `concat` joins the names of all routes, `force` uses `override`, `first` uses the highest priority route's name |
| `multiple.delimiter`    | Separator for `concat` (default `, `)                                                               |
| `multiple.priority`     | The route with the highest priority decides the strategy. Higher priority names come first          |
| `multiple.override`     | The whole name for `force`                                                                          |

## Users
Users are keyed by their UUID (use [uuidgenerator.net](https://www.uuidgenerator.net/)):

| Field                | Description                                                                                          |
|----------------------|------------------------------------------------------------------------------------------------------|
| `routes.allowed`     | Route IDs this user may use even when they are not public                                            |
| `routes.disallowed`  | Route IDs this user may never use                                                                    |
| `routes.overrides`   | Per-route JSON patches applied to the user's generated config. Only `port_hint` and `name` can change |
| `servers.<id>.allowed` / `disallowed` | Platform entry IDs of that server, same rules as routes                                |
| `servers.<id>.overrides` | Per-entry JSON patches. Only `name` and fields the platform marks as overridable, such as `turn.peers`, can change |

Overrides are [JSON merge patches](https://datatracker.ietf.org/doc/html/rfc7396).

> [!WARNING]
> User UUIDs are used for authentication. Treat them like passwords and never share them publicly.

For reference on protocols, transports, encryption modes, and socket types, see [REFERENCE.md](../REFERENCE.md).

## Generating Keys
To generate a new key pair for encryption:
```bash
./turnable config keygen
```

## Migrating From Older Configs
The format changed without a compatibility layer, old server files and client URLs are rejected. Regenerate client configs after converting the server file:
- `platform_id` and `call_id` moved into the platform entry's own section (`vk.call_id`), and a server now lists its platforms under `platforms`.
- `public_ip` is now `gateway`. The port is optional and defaults to the one in `listen_addr`.
- Provider `routes` and `users` are objects keyed by ID instead of arrays. A route's `address` and `port` became `target`, and `local_port` became `port_hint`. Route `encryption` moved to the platform entry.
- A user's `allowed_routes` became `routes.allowed`. The user fields `type`, `peers` and `forceturn` are gone. Set the peer count with `turn.peers` on the platform entry.
- Client URLs are now `turnable://` followed by a base64 blob, and client JSON uses the structure shown in [client configuration](../client/CONFIG.md).
