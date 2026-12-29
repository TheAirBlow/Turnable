# VKontakte &nbsp;·&nbsp; [🇷🇺 RU](VK_RU.md)
The VKontakte platform module (for a no-account alternative see [VK Teams](VKTEAMS.md)) authenticates with one of your own VK accounts and uses VK's video call system to obtain TURN credentials for Turnable to tunnel through.

## Platform Specifications
| Feature                         | Value             | Notes                                                            |
|---------------------------------|-------------------|------------------------------------------------------------------|
| **Max TURN connections per IP** | 10                | Limits concurrent peer connections from the same IP address      |
| **TURN bandwidth limit**        | 200 KB/s per peer | Outbound rate limit per peer connection in TURN mode             |
| **Per-IP rate limiting**        | Yes               | TURN server limits are enforced per IP address, not account      |
| **Shared TURN limits**          | No                | You can use 20 peers since VK provides 2 TURN servers by default |

**Recommended:** pair this platform with the `srtp` cloak and 10-20 peers per session. Set the peer count with `turn.peers`. VK hands out two TURN servers with 10 connections per IP each, so 20 peers is the ceiling.

## 1. Log in a VK account
Turnable authorizes calls as your own VK accounts, not anonymously. Every client manages its own accounts, the server does not hold or hand out any. Add an account once with:

```bash
./turnable platform vk login
```

It opens `https://login.vk.ru/blank` in your browser and walks you through copying the `p` cookie out of DevTools:

1. Make sure you are already logged into the VK account you want to add.
2. Open DevTools (F12), go to the **Application** tab, open **Cookies** and select `login.vk.ru`.
3. Find the cookie named `p` and copy its value.
4. Paste it into the terminal when prompted and press Enter.

Turnable stores the pasted `p` cookie as the account's session. Only paste this into Turnable's own prompt, never into a page or another program - it is your VK session.

Once accepted, the account is saved locally and `turnable platform vk login` prints the account's name.

## 2. Manage accounts
```bash
./turnable platform vk accounts    # list logged in accounts
./turnable platform vk delete <id> # remove one
./turnable platform vk reorder     # change the order accounts are tried in
./turnable platform vk refresh     # renew every account's session now, instead of waiting on the background job
```

Accounts are stored in `vk.json` inside the data directory (see [data_path](../REFERENCE.md#runtime-flags)). Nothing but that one cookie and a cached session are kept; no password ever passes through Turnable.

Every long-running command (`server`, `client`, `service server`) keeps every logged in account's session alive in the background for as long as the process runs, renewing it about once a day. A one-shot command like `platform vk login` does not need this, since it only renews the account it just added.

Accounts are tried in the order shown by `accounts`, which starts as the order they were logged in. `platform vk reorder <id>...` moves the listed accounts to the front in that order and leaves the others after them, and without arguments it asks for the new order by list position. Logging in again as an account that is already stored replaces it in place, so it keeps its position. The order is read on every authorization, so a change applies to the next call a client sets up. If one fails, Turnable moves on to the next. A failure that no retry can fix, such as a dead `p` cookie, marks the account as bad: it is skipped from then on and shown as `bad` in `accounts`. Temporary failures (network errors, captchas) only skip it for that attempt. `platform vk refresh` retries bad accounts and clears the mark if their cookie works again, and logging the account in again does the same.

## 3. Platform entry
Accounts live on each client, so a platform entry never names one. The module starts its own call with the account, so no call link or call ID is needed. A platform entry with `"platform": "vk"` keeps its VK options in a `vk` section:

```json
"vk-turn": {
  "platform": "vk",
  "vk": {
    "type": "turn"
  }
}
```

| Field     | Type   | Required | Description                                                                                                  |
|-----------|--------|----------|----------------------------------------------------------------------------------------------------------------|
| `type`    | string | Yes      | `turn` tunnels through the call's TURN servers and needs a server `gateway`. `sfu` tunnels through the call's SFU, see [SFU mode](#sfu-mode). |

The other fields belong to [SFU mode](#sfu-mode).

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
"vk-sfu": {
  "platform": "vk",
  "vk": {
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


## Runtime Flags
See [Runtime Flags](../REFERENCE.md#runtime-flags) for how these are set, through `-f`/`--flag`, their environment variable, or live in service mode.

| Flag               | Type   | Description                                                                                                                                                       |
|--------------------|--------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `vk.managed_mode`  | bool   | Service mode only. Skips the interactive login prompt entirely and expects accounts to be pushed in over the service socket's `AddVkAccount` request, by whatever process manages auth for that deployment. `turnable platform vk login` refuses to run while this is set. |

VK HTTP traffic goes through the [http_proxy](../REFERENCE.md#runtime-flags) flag when it is set.

## Service mode
A service client manages accounts over the socket. `AddVkAccount` pushes a session cookie, `ListVkAccounts` returns the accounts in the order they are tried without their cookies, and `ReorderVkAccounts` changes the order. In the service CLI these are `vk-accounts` and `vk-reorder <id>...`.

Every connected client also gets a `VkAccountEvent` the moment the stored accounts change, so a panel does not have to poll:

| Event | When |
|-------|------|
| `ADDED` | An account was logged in |
| `MARKED_BAD` | An account became unusable. `account.bad` says why, and the panel should ask the user to log in again |
| `RESTORED` | A bad account works again, after a refresh or a new login |
| `DELETED` | An account was removed |
| `REORDERED` | The order changed, fetch the list again |

The Go client delivers them as `EventVkAccount`. Events cover every change the service process makes: authorizing a call, the background refresh and the requests above. A separate `turnable platform vk` command edits the same `vk.json` and takes effect on the next authorization, but it is not announced.
