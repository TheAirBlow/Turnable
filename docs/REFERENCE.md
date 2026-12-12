# Turnable Reference &nbsp;·&nbsp; [🇷🇺 RU](REFERENCE_RU.md)
## Connection Types
| Type     | Description                                                                                                    |
|----------|----------------------------------------------------------------------------------------------------------------|
| `relay`  | Tunnels traffic through the platform's TURN server to the Turnable server gateway.                             |
| `direct` | Tunnels traffic through the platform's TURN server directly to the destination server. **⚠️ Not recommended.** |
| `p2p`    | Hides traffic inside fake screencasts routed through the platform's SFU. **⚠️ WIP**                            |

## Protocols
| Protocol | Description                                                           |
|----------|-----------------------------------------------------------------------|
| `none`   | No protocol at all. **⚠️ Not recommended and is dangerous to use.**   |
| `dtls`   | Raw DTLS. Simple but detectable. Only supported in `relay` mode.      |
| `srtp`   | DTLS+SRTP. Mimics real media traffic. Forced in `p2p` mode.           |

## Transports
| Transport | Description                                                                                                            |
|-----------|------------------------------------------------------------------------------------------------------------------------|
| `mpath`   | Default. One multipath session over all peers. Recommended for all routes.                                             |
| `none`    | No transport protocol at all. Only use for UDP routes.                                                                 |
| `kcp`     | [KCP](https://github.com/xtaci/kcp-go) - reliable and stable ordered stream over UDP. Recommended for TCP routes.      |
| `sctp`    | [SCTP](https://en.wikipedia.org/wiki/Stream_Control_Transmission_Protocol) - supported but not ideal. Not recommended. |

## Socket Types
| Сокет | Описание                                                                                                |
|-------|---------------------------------------------------------------------------------------------------------|
| `tcp` | [TCP](https://en.wikipedia.org/wiki/Transmission_Control_Protocol) connection (for VLESS, Trojan, etc.) |
| `udp` | [UDP](https://en.wikipedia.org/wiki/User_Datagram_Protocol) connection (for WireGuard, Hysteria, etc.)  |

## Session Transports
Relay mode only. Picked by the route transport, all routes of a config must use the same one.

| Session  | Description                                                                             |
|----------|-----------------------------------------------------------------------------------------|
| `mpath`  | Used by the `mpath` transport. Fastest and most stable, recommended.                    |
| `legacy` | Used by `kcp`, `sctp` and `none`. Packets are spread across peers in round-robin order. |

With `mpath`, the outer DTLS/SRTP encryption is replaced by cheap masking, since the traffic is already encrypted. Set `mask=off` to keep it.

## Encryption Modes
| Mode        | Description                                                 |
|-------------|-------------------------------------------------------------|
| `handshake` | Encrypts only the initial handshake. Faster, less overhead. |
| `full`      | Encrypts all traffic end-to-end.                            |

Encryption modes only apply to legacy transports, `mpath` always encrypts everything.

## Runtime Flags
Runtime flags are strongly typed switches read by name (e.g. `vk.manual_captcha`), independent of the JSON config. They can come from three places, lowest priority first:
- the flag's own default;
- its environment variable, the key uppercased with every `.` turned into `_` (so `vk.manual_captcha` reads `VK_MANUAL_CAPTCHA`);
- `-f`/`--flag` on any `turnable` command, as `key=value`, comma-separated for several: `./turnable client -f vk.manual_captcha=0,vk.quit_after_auth=1,non_interactive`. A key with no `=` is treated as `=1` (true). `1` and `true` (also `0` and `false`) are interchangeable for bool flags.

`-f list` prints every flag with its type, current value, default and description instead of running the command. In service mode, flags can also be read and changed live through the `flags` and `set-flag` commands (see [service setup](service/SETUP.md)); the service forces `non_interactive` to `true` and locks it, so it cannot be set back from either side.

| Flag              | Type | Description                                                                 |
|-------------------|------|------------------------------------------------------------------------------|
| `non_interactive` | bool | Disable interactive prompts (always `true` and locked in service mode).    |
| `quit_after_auth` | bool | Exit with code 0 as soon as platform authorization succeeds.                |

Platform-specific flags are listed in the [platform guides](platforms/VK.md#runtime-flags).