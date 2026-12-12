# Turnable Server Setup Guide &nbsp;·&nbsp; [🇷🇺 RU](SETUP_RU.md)
## Quick Start
Keep in mind that Turnable is just a tunnel, you still need a VPN or proxy client. We recommend [WireGuard](https://www.wireguard.com/quickstart/).

## Platform specific guides
- [Windows Setup](WINDOWS.md)
- [Linux Setup](LINUX.md)

### 1. Generate keys
```bash
./turnable config keygen
```

You'll get output like:
```
priv_key=whH/S/GPFJ37zGv8n...
pub_key=BWEx0ygunbFJFCrIN...
```

### 2. Create configuration
Create a `config.json` file with your servers and providers. The interactive wizard does the same and writes the file for you:
```bash
./turnable config bootstrap
```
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
          "public": true
        }
      },
      "pub_key": "BWEx0ygunbFJFCrIN...",
      "priv_key": "whH/S/GPFJ37zGv8n...",
      "listen_addr": "0.0.0.0:56000",
      "gateway": "203.0.113.45",
      "provider": "provider_main",
      "cloak": "srtp",
      "public": true
    }
  },
  "providers": {
    "provider_main": {
      "type": "raw",
      "routes": {
        "https": {
          "target": "127.0.0.1:443",
          "socket": "tcp",
          "name": "HTTPS Server"
        }
      },
      "users": {
        "550e8400-e29b-41d4-a716-446655440000": {
          "routes": {
            "allowed": ["https"]
          }
        }
      }
    }
  }
}
```

This is the recommended setup: VK Teams or VK, the `srtp` cloak, and 10-20 peers per session. Use VK Teams if you do not want a VK account. Each of VK's two TURN servers allows 10 connections per IP, so 20 peers is the ceiling.

Generate UUIDs at [uuidgenerator.net](https://www.uuidgenerator.net/).

### 3. Start the server
```bash
./turnable server
```

Available flags:
```
-c, --config string   server config JSON file path (default "config.json")
-V, --verbose         enable verbose debug logging
```

### 4. Generate client configs
Create a config for each user:
```bash
./turnable config generate <user-uuid> [route-id1 route-id2 ...]
```

Flags:
```
-c, --config string   server config JSON file path (default "config.json")
-s, --server string   only include this server (repeatable)
-j, --json            output config in json format
```

The generated URL or JSON is all you need to send to your users.

## Detailed Configuration
For detailed information about server configuration options, see the [server configuration reference](CONFIG.md).