# Turnable Client Setup Guide &nbsp;·&nbsp; [🇷🇺 RU](SETUP_RU.md)
## Quick Start
Keep in mind that Turnable is just a tunnel, you still need a VPN or proxy client. We recommend [WireGuard](https://www.wireguard.com/quickstart/).

## Platform specific guides
- [Android Setup](ANDROID.md)
- [Windows Setup](WINDOWS.md)
- [Linux Setup](LINUX.md)

### 1. Get a client config
Ask the server operator for a config file or generate one yourself. You'll receive a JSON file or a turnable:// URL.

The recommended setup uses VK Teams, which needs no account, or VK, with the `srtp` cloak and 10-20 peers per session. A well-generated config already has these, so check that `cloak` is `srtp` and `turn.peers` is between 10 and 20.

If the config offers several servers or platforms, the client picks one automatically (see [Choosing a Server and Platform](CONFIG.md#choosing-a-server-and-platform)). Pass `--server` and `--platform` to narrow that down, or `--server list` / `--platform list` to print the available choices.

### 2. Run the client
```bash
./turnable client -l 127.0.0.1:1080 <config-file-or-url>
```

The client listens on the address you specified. Without `-l` it listens on `127.0.0.1` and uses the ports suggested by the config.

### 3. Connect your app
Point your VPN or proxy client to the address where Turnable is listening. That's it!

## Command flags
```
-l, --listen string    local TCP/UDP listen address (ip:port) (default "127.0.0.1:0")
-s, --server string    server to connect to, or "list" to print every available one
-p, --platform string  comma separated platform IDs tried in that order, "@" for the rest by priority, "!id" to drop one, or "list" to print every available one
    --force-platform   never switch to another platform once this one runs out of retries
-r, --retries int      override every platform's fallback.retries (-1 retries forever)
-o, --option string    subscription connection by list position or name, "list" prints them
-i, --no-interactive   disable prompts
-V, --verbose          enable verbose debug logging
-f, --flag strings     set a runtime flag as key=value (see ../REFERENCE.md#runtime-flags)
```

The `[config]` argument is a configuration URL, a path to a JSON file, or a path to a text file holding a single-line URL. It defaults to `config.json`. An `http(s)://` subscription URL (or a file holding one) is also accepted in interactive mode: the client shows the subscription details and lets you pick a connection. See [Subscriptions](../SUBSCRIPTIONS.md) for what a subscription holds.

## Updating
```bash
./turnable update
```

It replaces the executable with the latest release. It refuses to run on dev builds or when already up to date unless you pass `-f`.

```
-f, --force   update even on dev builds or when already up to date
-c, --clean   remove leftover update files and exit
```

Each route listens on the port you pass with `-l`. When you pass none for a route, or port `0`, it uses the port the config suggests in `port_hint`, then the first address's port plus the route's index, then `10800` plus the route's index. Every route reuses the first address's host, so `-l 0.0.0.0:0` exposes all routes on the network with the suggested ports.

## Direct mode to a UDP server
If you want to connect straight to a UDP destination without a Turnable server in between, generate a direct config:

```bash
./turnable config direct <platform-id> <gateway-addr> -n [peers]
```

Flags:
```
-n, --peers int      how many peer connections to use (default 1)
    --option string   extra key=value field of the platform section (repeatable)
-j, --json        output config in json format
```

> [!WARNING]
> This is insecure and not recommended. Use only if you know what you're doing.

## Detailed Configuration
For detailed information about client configuration options, see the [client configuration reference](CONFIG.md).


