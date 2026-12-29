# VK Teams &nbsp;·&nbsp; [🇷🇺 RU](VKTEAMS_RU.md)
The VK Teams platform module signs in as an anonymous guest and starts a call to obtain TURN credentials for Turnable to tunnel through. No VK account, call link or captcha is needed.

## Platform Specifications
| Feature                         | Value             | Notes                                                                 |
|---------------------------------|-------------------|-----------------------------------------------------------------------|
| **Max TURN connections per IP** | 10                | Limits concurrent peer connections from the same IP address           |
| **TURN bandwidth limit**        | 200 KB/s per peer | Outbound rate limit per peer connection in TURN mode                  |
| **Account required**            | No                | A guest identity is created on first use and reused afterwards        |

**Recommended:** this is the easiest platform to start with, since it needs no account. Pair it with the `srtp` cloak and 10-20 peers per session. Set the peer count with `turn.peers`. The TURN limits match the VK module.

## Platform entry
A platform entry with `"platform": "vkteams"` needs no options. The optional `vkteams` section holds `type`, plus the [SFU mode](#sfu-mode) options:

```json
"vkteams-turn": {
  "platform": "vkteams",
  "vkteams": {
    "type": "turn"
  }
}
```

| Field  | Type   | Required | Description                                                                           |
|--------|--------|----------|---------------------------------------------------------------------------------------|
| `type` | string | No       | `turn`, the default, tunnels through the call's TURN servers and needs a server `gateway`. `sfu` tunnels through the call's SFU, see [SFU mode](#sfu-mode). |

## SFU mode
In `sfu` mode peers ride on the call's SFU as a fake screencast, so no TURN server and no server `gateway` are involved. Every datagram goes out as one VP8 frame of the participant's screen, and the SFU forwards it to the others in the call. A 4 byte tag in front of each datagram pairs a client with the server, so several clients can share a call.

```mermaid
sequenceDiagram
    participant TC as Turnable Client
    participant BC as Buffer call
    participant TS as Turnable Server
    participant RC as Real call

    TC->>BC: Join the buffer call
    TC->>TS: Secure handshake and authorization
    TC->>TS: Platform handshake, number of calls wanted
    TS->>RC: Start the calls and join them
    TS-->>TC: Join links
    TC->>BC: Leave
    TC->>RC: Join, the server is already waiting
    Note over TC,RC: Handshake and tunnel run on the real call
```

The server keeps a long-lived buffer call. A client joins it only to ask for calls, then leaves. If the client cannot join the buffer call or its handshake fails, it relays the same request through another entry of the same server, see [signaling-only platforms](../REFERENCE.md#signaling-only-platforms). Either way the server answers with join links, and it has joined those calls before the client does.

The client keeps one peer per call, so `turn.peers` is also the number of calls it joins. Every peer in a call shares the screencast of one participant, so more peers in one call add no throughput.

| Field              | Side   | Description                                                                 |
|--------------------|--------|-----------------------------------------------------------------------------|
| `buffer`           | both   | Join link of the buffer call. The server joins it, clients are given it by generated configs. When empty, the server starts a new buffer call and logs its link. |
| `clients_per_call` | server | Peers a call holds before the server starts another one. Default `1`.       |
| `max_calls`        | server | Calls one client may be given. Default `1`.                                 |
| `members`          | server | Server participants waiting in every call. Peers are spread over them. Default `1`. |
| `bandwidth`        | both   | Outbound rate limit of a call in KiB/s. `0` means unlimited.                |

```json
"vkteams-sfu": {
  "platform": "vkteams",
  "vkteams": {
    "type": "sfu",
    "buffer": "<join link>",
    "clients_per_call": 8,
    "max_calls": 2,
    "bandwidth": 512
  },
  "turn": { "peers": 2 }
}
```

> [!CAUTION]
> SFU mode is new. The limits that decide how well it scales are not measured yet: how many calls one account may join at once, how much a call can carry, and whether one participant can start several screencasts. Expect to tune `clients_per_call`, `max_calls` and `bandwidth` by hand. The `srtp` and `mask` cloaks add nothing here, because the call is already encrypted, so use `none`.

## Guest identity
The first connection registers a guest and saves it to `vkteams.json` inside the data directory (see [data_path](../REFERENCE.md#runtime-flags)). The file holds the guest's token, so keep it private. If VK rejects the saved guest, Turnable replaces it once and continues. Every connection then starts its own call with that guest and uses the TURN servers it returns.

Registering guests too often may get your IP rate limited, which is why the identity is reused.
