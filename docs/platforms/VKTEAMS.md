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
A platform entry with `"platform": "vkteams"` needs no options. The optional `vkteams` section only accepts `type`:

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
| `type` | string | No       | Only `turn` is supported. It tunnels through the call's TURN servers and needs a server `gateway`. |

## Guest identity
The first connection registers a guest and saves it to `vkteams.json` inside the data directory (see [data_path](../REFERENCE.md#runtime-flags)). The file holds the guest's token, so keep it private. If VK rejects the saved guest, Turnable replaces it once and continues. Every connection then starts its own call with that guest and uses the TURN servers it returns.

Registering guests too often may get your IP rate limited, which is why the identity is reused.
