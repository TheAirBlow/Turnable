# Turnable &nbsp;·&nbsp; [🇷🇺 RU](README_RU.md)
Turnable is a VPN core that tunnels TCP/UDP traffic through [TURN](https://en.wikipedia.org/wiki/Traversal_Using_Relays_around_NAT) servers provided by platforms like VKontakte. Traffic is authenticated, multiplexed, and spread across multiple peer connections, with pluggable cloaks to mask and disguise it. An [SFU](https://bloggeek.me/webrtcglossary/sfu/) mode that would disguise traffic as a screencast is planned but not implemented yet. The entire codebase is modular and can be freely extended to add new features or support more platforms.

> [!CAUTION]
> This project is currently in a broken state due to VK's changes. I am working on completely redoing the architecture to better fit the current realities and allow for fallback options.

> [!NOTE]
> We recommend using [Frostbite](https://github.com/TheAirBlow/Frostbite) for managing the server.

## Features
1. Future-proof modular architecture
2. Full support for both TCP and UDP sockets
3. Tunneling through multiple peer connections to bypass ratelimits
4. Multiplexing to allow establishing multiple route connections
5. Multipath transport that keeps tunneled traffic in order across slow and fast peers
6. Authentication of every packet, with cloaks that mask the contents
7. Convenient user and route management with proper authentication
8. Overall more stable and less hacky implementation than others

## Recommended setup
For most deployments, use TURN mode with:
- **VK Teams** if you do not want to use a VK account, or **VK** if you already have accounts. Both hand out TURN peers with the same limits.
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
<summary>SFU mode - not implemented yet</summary>

SFU mode would send the session through the platform's SFU, disguised as a screencast stream. The platform section accepts `"type": "sfu"`, but connecting fails until the mode is implemented. TURN mode is the only working option.

```mermaid
sequenceDiagram
    participant App as Source
    participant TC as Turnable Client
    participant SFU as SFU (VK)
    participant TSM as Server - Main Peer
    participant TSD as Server - Dedicated Peer
    participant Dest as Destination

    TC->>SFU: Join call, locate server main peer SSRC by username
    TC->>SFU: SDP response with main peer SSRC + start fake screencast
    TSM-->>TC: ready ack

    TC->>TSM: auth
    TSM-->>TC: auth ack + dedicated peer SSRC

    TC->>SFU: SDP response with dedicated peer SSRC
    TSD->>SFU: SDP response with client peer SSRC
    Note over TC,TSD: Dedicated tunnel established

    loop Traffic
        App->>TC: TCP/UDP data
        TC->>TSD: Relay
        TSD->>Dest: Forwarded data
        Dest-->>TSD: TCP/UDP data
        TSD->>TC: Relay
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
**Quick start:** Follow the [client](docs/client/SETUP.md), [server](docs/server/SETUP.md) or [service](docs/service/SETUP.md) setup guide. \
**Android:** Use [Turnable App](https://github.com/TheAirBlow/TurnableApp), the official Android client, and follow the [Android setup guide](docs/client/ANDROID.md). \
**Configuration:** Detailed reference for [client](docs/client/CONFIG.md) and [server](docs/server/CONFIG.md) config schemas.

> [!NOTE]
> If something broke after an update, most likely the configuration format has changed.

## Missing features
- Built-in WireGuard / SOCKS5 server and client
- Database user and route management
- SFU connection type (fake screencast via SFU)

## Credits
- [vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy) - original project, on which Turnable is partially based on.

## License
[GNU General Public License v2.0](https://github.com/TheAirBlow/Turnable/blob/main/LICENCE)
