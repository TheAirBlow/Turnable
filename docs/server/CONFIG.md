# Turnable Server Configuration &nbsp;·&nbsp; [🇷🇺 RU](CONFIG_RU.md)
Server configuration uses a single JSON file that contains multiple servers and providers. Each server can offer several platforms and uses one provider.

## Basic Structure
```json
{
  "servers": {
    "main": {
      "platforms": {
        "vk-turn": {
          "platform": "vk",
          "vk": {
            "type": "turn"
          },
          "turn": {
            "peers": 10
          },
          "public": true,
          "name": "VK TURN",
          "priority": 10
        }
      },
      "pub_key": "BWEx0ygunbFJFCrIN...",
      "priv_key": "whH/S/GPFJ37zGv8n...",
      "listen_addr": "0.0.0.0:56000",
      "gateway": "203.0.113.45",
      "provider": "provider_main",
      "cloak": "srtp",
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
              "allowed": ["vk-turn"],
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

The example uses the recommended setup: VK or VK Teams, the `srtp` cloak and 10 peers per session. Tune `turn.peers` between 10 and 20, the ceiling imposed by VK's two TURN servers with 10 connections per IP each.

## Access Rules
Servers, platform entries and routes all follow the same rules for a user:
- **Public** items (`"public": true`) are available to everyone without being listed.
- **Allowed** items are available to that user even when they are not public.
- **Disallowed** items are never available to that user, even when they are public or allowed.

A server is reachable by a user when it is public or the user has an entry for it under `servers`. Within it, the user's `allowed` and `disallowed` lists apply to platform entries.

## Server Configuration Fields
| Field         | Type    | Required | Description                                                                                  |
|---------------|---------|----------|----------------------------------------------------------------------------------------------|
| `type`        | string  | No       | `relay` for TURN mode. Default and the only server type.                     |
| `platforms`   | object  | Yes      | Platform entries by ID, see below.                                           |
| `pub_key`     | string  | Yes      | Public key in ML-KEM-768 format.                                             |
| `priv_key`    | string  | Yes      | Private key matching the public key, in ML-KEM-768 format.                   |
| `listen_addr` | string  | Yes      | Listen address as IP:port, usually `0.0.0.0:port`.                           |
| `gateway`     | string  | TURN     | Public IP or hostname clients connect to. Port defaults to `listen_addr`. Required for TURN platforms, SFU platforms need none. |
| `provider`    | string  | Yes      | Provider ID to use for this server.                                          |
| `cloak`       | string  | No       | Cloak for every peer connection. Must match the clients. See [Cloaks](../REFERENCE.md#cloaks). |
| `grace`       | string  | No       | How long a session that lost every peer keeps its open TCP and UDP connections while it waits for the client to rejoin, as a duration such as `30s` or `5m`. Default `1m`. See [session recovery](../REFERENCE.md#session-recovery). |
| `public`      | boolean | No       | Available to all users without being listed.                                 |
| `fallback`    | object  | No       | Default `retries` and `randomize_order` for generated configs. See [client configuration](../client/CONFIG.md#retrying-and-switching-platforms). |

### Platform Entries
| Field        | Type    | Required | Description                                                                          |
|--------------|---------|----------|--------------------------------------------------------------------------------------|
| `platform`   | string  | Yes      | Platform ID, for example `vk`.                                                    |
| `public`     | boolean | No       | Available to all users without being listed.                                      |
| `name`       | string  | No       | Display name for generated client configs.                                        |
| `priority`   | integer | No       | Higher wins. Ties follow declaration order or `fallback.randomize_order`. Default `0`. |
| `signaling_only` | boolean | No | Relays other platforms' handshakes and carries no traffic. See [Signaling-Only Platforms](../REFERENCE.md#signaling-only-platforms). |
| `turn`       | object  | No       | `peers` is the peer count per session. Default 1.                                 |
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
| `target`     | string  | Yes      | Destination IP or hostname and port (`host:port`)                                     |
| `socket`     | string  | Yes      | Socket type: `tcp` or `udp` (see [Socket Types](../REFERENCE.md))                     |
| `port_hint`  | integer | No       | Local port suggested to clients for this route, written into generated configs        |
| `name`       | string or object | No | Display name, see below                                                         |
| `public`     | boolean | No       | Available to all users without being listed for them                                  |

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

For reference on layers, cloaks, socket types and MTU, see the [Turnable reference](../REFERENCE.md).

## Generating Keys
To generate a new key pair for authentication and the key exchange:
```bash
./turnable config keygen
```

## Migrating From Older Configs
The format changed without a compatibility layer, old server files and client URLs are rejected. Regenerate client configs after converting the server file:
- `platform_id` became `platform`, and a server now lists its platforms under `platforms`. Call IDs are gone: VK and VK Teams start their own call.
- `public_ip` is now `gateway`. The port is optional and defaults to the one in `listen_addr`.
- Provider `routes` and `users` are objects keyed by ID instead of arrays. A route's `address` and `port` became `target`, and `local_port` became `port_hint`. Route `encryption` is gone, the server-wide `cloak` replaces it.
- A user's `allowed_routes` became `routes.allowed`. The user fields `type`, `peers` and `forceturn` are gone. Set the peer count with `turn.peers` on the platform entry.
- `proto` (server), `mask` (client), `encryption` (platform entry) and `transport` (route) are gone. Every session uses the multipath transport. Packets are authenticated but not encrypted, a cloak is what hides their contents.
- Every peer now sets up its own encrypted channel before it authorizes or joins a session, so clients and servers older than this change cannot talk to each other. Update both.
- Client URLs are now `turnable://` followed by a base64url blob of a binary config, and client JSON uses the structure shown in [client configuration](../client/CONFIG.md).
