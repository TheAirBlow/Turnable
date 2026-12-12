# Turnable Subscriptions &nbsp;·&nbsp; [🇷🇺 RU](SUBSCRIPTIONS_RU.md)
A subscription is an HTTP(S) URL served by a control panel such as Frostbite. It returns the connections a user may use as `turnable://` links, and describes the account in response headers: traffic, expiry, support links and notices. Turnable fetches it, shows what it says and runs the connection you pick.

## Using a subscription
### Command line
```bash
./turnable client https://panel.example/sub/<token>
```

Without `-o` the client prints the title, traffic, expiry, links and announcement, lists the connections and asks you to pick one. With `-o` nothing is asked, so it also works with `--no-interactive`:

| Flag | Meaning |
|------|---------|
| `-o list` | Print the subscription and its numbered connections, then exit |
| `-o <number>` | Run the connection at that position of the list, counting from 1 |
| `-o <name>` | Run the connection with exactly that name |

```bash
./turnable client -o list https://panel.example/sub/<token>
./turnable client -o 2 https://panel.example/sub/<token>
```

The subscription is fetched once at start, so restart the client to pick up changes. `config mtu` takes the same `-o` flag.

### Service mode
Service mode has no groups unless you create them. A group is a named set of client instances. A group of type `subscription` is a group that follows a subscription: its members each run one of the subscription's connections, and the group holds the metadata and the refresh settings, so the subscription is fetched once for all of them.

There are three ways to get a subscription group:

```
start-client https://panel.example/sub/<token> 127.0.0.1:8001 my-id "My VPN" true --option=1 --refresh=15
create-group "My plan" https://panel.example/sub/<token>
start-client - 127.0.0.1:8002 other-id "Second" true --group=<group id> --option=0
```

- Starting a client from a subscription URL creates a group for it and puts the new instance in it. `--group-name` names the group, and the subscription title is used when it is missing.
- `create-group` with a URL creates the group with no members. Members join by being started with `--group=<id>` and an empty config (`-` in the CLI), and `--option` picks their connection. A group can have several members, also on the same connection.
- Instances join a plain group the same way, with a config of their own, or later with `update-instance <id> group=<id>`. `group=none` takes an instance out of its group. Only subscription groups hand out configs, so an instance cannot be moved into one.

| Option | Default | Meaning |
|--------|---------|---------|
| `--option=<n>` | `0` | Index of the connection to run, as listed by `fetch-subscription` |
| `--refresh=<minutes>` | `30` | Time between refreshes, from 1 minute to 7 days |
| `--no-refresh` | off | Never refresh on a timer, `refresh-group` still works |

In the protocol these are `subscription_option`, `subscription_refresh_minutes` and `subscription_auto_refresh` of `StartClientRequest` and `CreateGroupRequest`, plus `group_id` and `group_name`. `UpdateGroupRequest` changes the name and the refresh settings of an existing group.

Every refresh does this:
- It fetches the subscription once for the whole group and stores the metadata, so traffic, expiry and announcements stay current.
- It finds the connection of each member, by name first and by index when the name is gone.
- A member whose link changed switches to the new link without disconnecting. A running client keeps its connection and uses the new link once it drops or gets kicked, a stopped one just stores it. The other members are left alone. The `platform_id`, `force_platform` and `retries` overrides are kept.
- If the subscription is unreachable, answers with an error, or no longer offers a member's connection, the affected instances keep running on their last config. The failure is shown as `error` on the group and the next try happens on schedule.

Changing a member's `config`, or moving it to another group, takes it out of the subscription. It keeps running the config it has.

Groups, their members and their connections are saved in the data directory, so everything survives a service restart, also when the panel is down at that moment. The link inside a running instance is additionally kept current by the server itself, see [Config Updates](REFERENCE.md#config-updates).

Everything the panel sent is available to service clients:

| What | How |
|------|-----|
| Show a subscription before starting anything | `fetch-subscription <url>` (`FetchSubscription`) |
| Groups, their members and subscription details | `groups` (`ListGroups`), and `group_id` in `get <id>` |
| Refresh right now | `refresh-group <id>` (`RefreshGroup`) |
| Change a group | `update-group <id> name=<name> auto-refresh=<bool> refresh=<minutes>` (`UpdateGroup`) |
| Remove a group | `delete-group <id> [instances]` (`DeleteGroup`). Its instances stay and run their last connection, `instances` removes them too |
| Learn that something changed | A `GroupEvent` is pushed when a group is created, changed, refreshed, joined, left or deleted, and an `UPDATED` instance event follows each member that took a new link |

`SubscriptionInfo` holds the URL, title, announcement, support URL, web page URL, profile name, upload, download, quota, expiry, the interval the server asks for, the routing link, every other header the panel sent, the time of the last fetch, the connection names and the refresh state. The service never refreshes on the interval the server asks for, only on its own setting.

### Proxy and User-Agent
Subscriptions are fetched through [http_proxy](REFERENCE.md#runtime-flags) when it is set. The User-Agent is `Turnable/<version> (cli)` for the command line and `Turnable/<version> (service)` in service mode.

## Response format
The body holds one `turnable://` link per line, either as plain text or encoded in base64. Lines that are not `turnable://` links are ignored, and the body may be up to 4 MiB. A connection's name is the `name` inside its config.

| Header | Meaning |
|--------|---------|
| `Profile-Title` | Title of the subscription. Plain text or `base64:<value>` |
| `Announce` | A notice for the user. Plain text or `base64:<value>` |
| `Support-Url` | Where the user gets help |
| `Profile-Web-Page-Url` | The user's page on the panel |
| `Subscription-Userinfo` | `upload=<bytes>; download=<bytes>; total=<bytes>; expire=<unix seconds>`. `total=0` means unlimited and `expire=0` never expires |
| `Profile-Update-Interval` | Hours between refreshes the panel would like |
| `Content-Disposition` | `filename` is the name of the profile, usually the username |
| `Routing` | A routing profile link for apps that support it. Turnable passes it on without interpreting it |

Any other header is passed on as it is, except the plain transport ones such as `Content-Length` or `Set-Cookie`. This is how panels hand app specific options to Turnable apps.

## Writing a control panel
These rules keep refreshing cheap and make sure clients never restart for no reason.

- Recognize Turnable by a User-Agent that contains `turnable`, in any letter case. Answer it with `turnable://` links and answer other apps with their own formats.
- Keep the links byte for byte identical while the connection has not changed. A refresh compares the link, and a different one makes the instance switch to it on its next reconnect. Do not put timestamps, nonces or random ordering into a link.
- Keep connection names unique and stable. They identify a connection across refreshes. The position in the list is only a fallback.
- Answer `200` with at least one link. Use `403` or `404` for a token that is revoked or unknown. Expired and over quota users should still get `200` with accurate `Subscription-Userinfo` and an `Announce`, so their app can say why it stopped working.
- Send `Subscription-Userinfo` in bytes and unix seconds, and send `Cache-Control: no-store`.
- Keep `Profile-Title` and `Announce` short, and send them as `base64:` when they are not plain ASCII.
- Expect a refresh every 30 minutes per client by default. Do not rate limit below that, and do not rely on `Profile-Update-Interval` to slow clients down.
- Treat the token in the URL as a secret. The service stores the URL in its state directory.
- Changes to what the server sends a connected client, such as platforms or routes, need nothing from the panel. The Turnable server pushes them, see [Config Updates](REFERENCE.md#config-updates).
