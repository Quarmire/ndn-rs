# ndn-fwd

`ndn-fwd` is the standalone forwarder binary. This page covers
day-2 operation: starting, inspecting state, applying changes,
shutting down cleanly.

For first-run setup see [Running the forwarder](../quickstart/running-the-forwarder.md).
For containerised deployment see [Self-hosting](../guides/self-hosting.md).

## Lifecycle

```sh
ndn-fwd --config /etc/ndn-fwd/ndn-fwd.toml
```

`ndn-fwd` reads `--config` (or `$NDN_CONFIG`, or `./ndn-fwd.toml`),
opens its listeners, restores strategy and route pins from
`~/.ndn/strategy-choice.toml` and `~/.ndn/routes.toml`, and starts
serving.

`Ctrl-C` (or `SIGTERM`) triggers a clean shutdown: open faces drain,
the PIT is allowed to empty (up to a grace window), strategy and
route pins are persisted, the process exits 0.

The systemd unit at `deploy/systemd/ndn-fwd.service` (when using the
deploy stack) handles restart and journal capture.

## Inspecting state

`ndn-ctl` is the operator CLI. It speaks the TLV management
protocol against the running forwarder.

| Verb | What it shows |
|---|---|
| `ndn-ctl status` | Forwarder summary: NFD-compatible status, version, timestamps, uptime, table counts, and packet counters. |
| `ndn-ctl face list` | Every face with kind, scope, persistency, byte/packet counters. |
| `ndn-ctl fib list` | FIB entries by prefix with nexthops. |
| `ndn-ctl rib list` | RIB entries (registered prefixes, origin, expiry). |
| `ndn-ctl strategy list` | Per-prefix strategy choice. |
| `ndn-ctl cs info` | Content store size, hits, misses, eviction count. |
| `ndn-ctl routing status` | Active routing protocol and its typed status. |
| `ndn-ctl neighbor list` | Discovery-protocol neighbour table. |

Full verb catalogue: [Management verbs](../reference/mgmt-verbs.md).

The graphical equivalent is `ndn-dashboard`; see
[Running the dashboard](../guides/running-the-dashboard.md).

## Applying changes

Most knobs can be set at runtime via the mgmt protocol; restart is
only needed for `[engine]` and `[face.*]` listener changes.

| Change | Restart? |
|---|---|
| Add/remove a route | No — `ndn-ctl route add` / `route remove`. |
| Pin a strategy | No — `ndn-ctl strategy set`. |
| Adjust CS capacity | No (LRU resize) / Yes (variant change). |
| Add a new face listener | Yes — re-read `[face.*]`. |
| Change pipeline depth | Yes — `[engine]` knobs. |
| Change log filter | No — `ndn-ctl log set <filter>`. |

## Management trust & bootstrap

Who may manage the forwarder is decided per command:

- **On the local Unix socket**, the kernel reports who is connecting. The
  daemon's own user, root, and members of `[security] trust_admin_groups` are
  *local operators*: their commands (`ndn-ctl route add`, an app registering
  its prefix, `ndn-fwd adopt`, …) are accepted without a signature, with the
  default configuration. Run `ndn-ctl` as the daemon's user, or add a group you
  belong to to `trust_admin_groups`.
- **Anyone else** — another local user, or a command arriving on a network
  face — must sign the command with a key the forwarder trusts
  (`[security.mgmt] trust_anchor_pib`). With no anchor configured such
  commands are refused `403`, and the refusal says why and what to do.
- Trust-changing verbs (`adopt`, `enroll`, `renew`, `revoke`, `context
  refresh`, recovery) are accepted only from local operators, never from a
  signature alone, and never over `/localhop`.

Operators and **program peers** are two lists. The face socket is
world-connectable, so any local user can connect and ask for a face. Its
Data is believed without validation (a *program face*) only when the peer is
the daemon's own user, root, or a member of `[security] program_groups`;
every other user's connection works, but the Data it delivers is validated
and only Data that passes is cached. `trust_admin_groups` does not add
program peers, and `program_groups` does not add operators. **Membership in
`program_groups` skips Data validation for that user's sockets**: list only
groups you trust as you trust the daemon's own user. A face the forwarder
opens for a client at its request (a shared-memory face from `faces/create`)
has the trust of that client's own socket, never more.

To manage the forwarder from another user or host, bootstrap a command
anchor **out-of-band**, once per forwarder:

```bash
# 1. Create the operator identity + a self-signed trust anchor.
ndn-sec --pib /etc/ndn/mgmt-pib keygen --anchor /op/alice

# 2. Point the forwarder at that anchor PIB and restart.
#    [security.mgmt]
#    trust_anchor_pib = "/etc/ndn/mgmt-pib"

# 3. Export the operator identity to carry into the dashboard / another host.
ndn-sec --pib /etc/ndn/mgmt-pib export /op/alice -o op-alice.safebag
```

Now that operator can issue signed commands: `ndn-ctl` reads the PIB
directly, and the dashboard signs after you import `op-alice.safebag`
(its key is loaded into the dashboard keyring; commands validate against
the anchor configured in step 2). Read-only datasets (`*/list`,
`status/general`, `cs/info`) stay unsigned and work for everyone.

> **Mind the section.** `trust_anchor_pib` lives under `[security.mgmt]`
> — it configures *who may manage this forwarder*. It is **not** the same
> as `[security] identity`, which is the forwarder's *own* signing key (a
> separate role; you don't need it just to accept operator commands). A
> misplaced key is now rejected at startup with an `unknown field` error
> rather than being silently ignored.

> **Use a dedicated operator key, not a person's or a namespace's root.** The
> forwarder checks only that a command's key chains to an anchor in this PIB. It
> does not read that namespace's trust context, so it never learns of a
> revocation: a lost or removed device could go on managing this forwarder until
> its certificate expires. The same holds for `localhop_trust_anchor_pib`.
> To withdraw an operator, remove its anchor from the PIB and restart the
> forwarder.

## Faces and prefixes

Apps register their own prefixes via the IPC face. The operator
adds static routes for cross-host paths:

```sh
ndn-ctl face create udp://10.0.0.1:6363
ndn-ctl route add /lab faceid:<id>
```

The face ID comes from `face create`'s output; it is monotonic and
never recycled (project memory `feedback_face_id_no_recycle`).

Per-face NDNLPv2 options are toggled with `face update` (the `faces/update`
flag bits — 0 = LocalFields, 1 = LpReliability, 2 = CongestionMarking):

```sh
ndn-ctl face update <id> --flags 0x2   # enable LpReliability on a lossy link
```

Bits outside `--mask` (default: the bits in `--flags`) are preserved. See
[Per-face NDNLPv2 local fields](../reference/face-transports.md#per-face-ndnlpv2-local-fields).

## Logs

`ndn-fwd` writes structured logs to stderr (or the journal under
systemd). Filter and target taxonomy: [Logging](./logging.md).

## State that survives a restart

| Path | Contents |
|---|---|
| `~/.ndn/pib.db` | `KeyChain` identities, keys, certs. |
| `~/.ndn/strategy-choice.toml` | Per-prefix strategy pins. |
| `~/.ndn/routes.toml` | Static route pins added via `ndn-ctl route add --persist`. |
| `~/.ndn/measurements/` (optional) | Strategy measurement state. |

Move or back these up via `deploy/backup.sh`. Restore by copying
back before starting `ndn-fwd`.

## See also

- [Config reference](./config-reference.md) — every `ndn-fwd.toml` knob.
- [Logging](./logging.md) — log targets and filters.
- [Performance](./performance.md) — tuning under load.
- [Management verbs](../reference/mgmt-verbs.md) — one row per
  `nfdc`/`ndn-ctl` verb.
