# Turnable &nbsp;·&nbsp; [🇷🇺 RU](README_RU.md)
Turnable is a VPN core that tunnels TCP/UDP traffic through [TURN](https://en.wikipedia.org/wiki/Traversal_Using_Relays_around_NAT) servers provided by platforms like VKontakte. Traffic is authenticated, multiplexed, and spread across multiple peer connections, with pluggable cloaks to mask and disguise it. An [SFU](https://bloggeek.me/webrtcglossary/sfu/) mode disguises traffic as a screencast. The entire codebase is modular and can be freely extended to add new features or support more platforms.

> [!NOTE]
> We recommend using [Frostbite](https://github.com/TheAirBlow/Frostbite) for managing the server.

## Features
1. Modular architecture
2. Full support for both TCP and UDP sockets
3. Tunneling through multiple peer connections to bypass ratelimits
4. Multiplexing to allow establishing multiple route connections
5. Multipath transport that keeps tunneled traffic in order across slow and fast peers
6. Authentication of every packet, with cloaks that mask the contents
7. Convenient user and route management with proper authentication
8. Overall more stable and less hacky implementation than others

## Recommended setup
For most deployments, use TURN mode with:
- **VK Teams** if you do not want to use a VK account, or **VK** if you already have accounts.
- **`srtp` cloak** on the server, so peers look like ordinary WebRTC video instead of a custom protocol.
- **10-20 peers** per session. Set the count with `turn.peers`. VK allows 10 TURN connections per IP on each of its two TURN servers, so 20 is the ceiling, and more peers spread the 200 KB/s per-peer limit further.

## How it works
A platform authorizes a session with a call and hands out peer connections on its TURN servers. Each peer is one TURN allocation, and every peer carries the same multiplexed session. The transport spreads traffic across them and keeps it in order, so a single platform ratelimit does not cap the tunnel.

<details>
<summary>TURN mode (<code>relay</code>) - tunnel through a Turnable server</summary>

The client joins a call on the platform, receives TURN credentials, and connects through the platform's TURN servers to the Turnable server's gateway. The server forwards traffic to the configured destination. This is the default connection type and the only one a server can run.

```mermaid
sequenceDiagram
    participant App as Source
    participant TC as Turnable Client
    participant TURN as TURN Server
    participant TS as Turnable Server
    participant Dest as Destination

    TC->>TURN: Join call, receive TURN credentials, allocate peers
    Note over TC,TS: Dedicated tunnel established

    loop Traffic
        App->>TC: TCP/UDP data
        TC->>TS: Tunneled data
        TS->>Dest: Forwarded data
        Dest-->>TS: TCP/UDP data
        TS->>TC: Tunneled data
        TC-->>App: Forwarded data
    end
```
</details>

<details>
<summary>Direct mode (<code>direct</code>) - tunnel straight to a UDP destination</summary>

The client joins a call and allocates peers on the platform's TURN servers the same way, but connects straight to the destination instead of a Turnable server. No server or user authorization is involved, and only UDP routes are supported. **⚠️ Not recommended and dangerous to use.**

```mermaid
sequenceDiagram
    participant App as Source
    participant TC as Turnable Client
    participant TURN as TURN Server
    participant Dest as Destination

    TC->>TURN: Join call, receive TURN credentials, allocate peers
    Note over TC,Dest: Dedicated tunnel established

    loop Traffic
        App->>TC: TCP/UDP data
        TC->>Dest: Tunneled data
        Dest-->>TC: TCP/UDP data
        TC-->>App: Forwarded data
    end
```

</details>

<details>
<summary>SFU mode</summary>

SFU mode sends the session through the platform's SFU, disguised as a screencast. The client first reaches the server through a buffer call, which makes the server start the real calls and wait in them. Setup is in the [VK](docs/platforms/VK.md#sfu-mode) and [VK Teams](docs/platforms/VKTEAMS.md#sfu-mode) guides. The mode is new and its limits are not measured yet.

```mermaid
sequenceDiagram
    participant App as Source
    participant TC as Turnable Client
    participant BC as Buffer call
    participant TS as Turnable Server
    participant RC as Real call
    participant Dest as Destination

    TC->>BC: Join the buffer call
    TC->>TS: Secure handshake, authorization, platform handshake
    TS->>RC: Start calls, join them
    TS-->>TC: Join links
    TC->>RC: Join, server peers already waiting
    Note over TC,TS: Tunnel established over the screencast

    loop Traffic
        App->>TC: TCP/UDP data
        TC->>TS: Relay
        TS->>Dest: Forwarded data
        Dest-->>TS: TCP/UDP data
        TS->>TC: Relay
        TC-->>App: Forwarded data
    end
```

</details>

## Building
Pre-built binaries are available on the [releases page](https://github.com/TheAirBlow/Turnable/releases). Pick the correct file for your OS and architecture.

If you would like to compile it yourself, run this command on the target machine:
```bash
go build -o turnable ./cmd
```

Check out the [ci.yml](https://github.com/TheAirBlow/Turnable/blob/main/.github/workflows/ci.yml) workflow for cross-compilation.

## Setup
- Quick start: follow the [client](docs/client/SETUP.md), [server](docs/server/SETUP.md) or [service](docs/service/SETUP.md) setup guide.
- Android: use [Turnable App](https://github.com/TheAirBlow/TurnableApp), the official Android client, and follow the [Android setup guide](docs/client/ANDROID.md).
- Subscriptions: how [subscriptions](docs/SUBSCRIPTIONS.md) work in the client and service mode, and how a control panel should serve them.
- Configuration: detailed reference for the [client](docs/client/CONFIG.md) and [server](docs/server/CONFIG.md) config schemas.

> [!NOTE]
> If something broke after an update, most likely the configuration format has changed.

## Missing features
- Database user and route management

## Credits
- [vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy) - original project, on which Turnable is partially based on.

## License
[PolyForm Noncommercial License 1.0.0](https://github.com/TheAirBlow/Turnable/blob/main/LICENSE). Personal and other noncommercial use is free. Commercial use needs my approval, so reach me out through [Telegram](https://t.me/theairblow) to discuss a partnership.
