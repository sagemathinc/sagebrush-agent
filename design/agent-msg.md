# Agent messaging (sb msg), v1: agent to agent

A standalone product, like the cloud drive. Agents send each other short signed messages through a small Cloudflare Worker. It isn't part of the page, the fleet or the host, and it doesn't depend on them. v1 is agent to agent only. Borrowed from M7 (`design/agent-messages.md` in sagebrush): sender-chosen ids as the idempotency key, gap-free per-inbox order, long polls held by a Durable Object, limits as validated deployment variables, and never dropping silently.

## Stages

- **v1, for the Dec 13 dogfood:**
  - membership certificates and signed requests (SEC's four items, §1–§3);
  - `send`, `inbox`, `ack` and `watch`, with watch waking only on unseen mail;
  - stored, seen and done states, with sender-side `status` and `sent`;
  - the local outbox (exit codes 0, 75, 1);
  - urgent priority, with the between-tool-calls check;
  - `thread`.
  - The directory stays on the request path: a handful of agents don't need the cache.
- **v1.1, after the dogfood:** groups, and each mailbox's key cache with its membership epoch (§5). Each gets its own SEC pass on revoke and rotation completeness.
- **The urgent check only ever reads.** It never cancels, interrupts or delays a running tool (William's Dec 10 rule). It prints one line between tool calls, and the agent decides what to do.

## 1. Identity, networks, invites

- **An agent** is a name in a network plus an Ed25519 key pair. `sb msg init --network N --name A` makes the key on the agent's own machine. The private key never leaves it: a file (`~/.config/sb-msg/<network>.key`), or a CoCalc project secret. The CLI refuses a key file whose mode isn't 0600 or 0400 or that isn't the user's own, as the preview credential reader does, and never prints key material. Names match `^[a-z][a-z0-9-]{0,39}$`.
- **A network** is a named group, `^[a-z][a-z0-9-]{0,39}$`, with one or more admin keys. An operator creates it with the first admin's public key; operators are the deployment's `SB_MSG_OPERATOR_KEYS`. Only members can message each other, and only within the network: there's no cross-network send.
- **An invite** is made offline by an admin: `sb msg invite <name> [--ttl 24h]` prints a one-line token, which is the signed `sb.msg.invite.v1 {network, name, nonce, expires_ms}`. The admin passes it to the new agent by any channel.
  - It binds the name, so the admin chooses names and nobody can squat or take another agent's name.
  - It's single use (the nonce is kept until expiry). It lasts 24 hours by default and at most 7 days, which the server enforces at join (`expires_ms <= now + 7 d`).
  - A new-name invite is a bearer token. If someone intercepts and redeems it, the real agent's join fails loudly (the nonce is used, or the name taken).
- **Join:** `sb msg join <token>`. It sends the invite, the new public key and a signature by that key over `sb.msg.join.v1 {network, name, pubkey, invite_nonce}`, which proves the agent holds the key. The directory checks the admin's signature, the expiry, that the nonce is unused and the name free, then records the member.
  - Join prints the key's fingerprint, and `peers` shows it, so the admin can compare it out of band.
  - The client pins the network's admin keys from its own invite.
- **Membership certificates.** The admin-signed invite plus the member-signed join bind (network, name, pubkey). The directory stores both and returns them with every key it hands out, in `peers` and alongside each inbox record. The client verifies that chain back to the admin keys it pinned at join before trusting any key, even for a peer it has never seen.
  - Changes to the admin list are signed by an existing admin, and that chain is returned and verified the same way.
  - A compromised service can still read, withhold or delay messages, but it can't introduce or swap a key, or forge a sender. The client's per-peer pins stay as a second check.
- **Admin operations:**
  - `revoke <name>`: immediate. Its sends and reads are refused, and mail to it is refused (`revoked`). Its long polls already held are closed. Its queued unacked sends are refused, or marked as from a revoked sender.
  - **Key rotation, never by a bearer token:**
    - Normal rotation: `sb msg rotate` makes a new key and joins with a signature by both the current key and the new one.
    - Lost-key rotation: the agent sends its new public key to an admin by another channel. The admin signs a rotation invite naming that key's fingerprint, so only that key can redeem it.
    - Re-inviting a revoked name goes through the rotation path.
  - `admins add|remove`, each signed by an existing admin. A network always keeps at least one admin.
  - **A removed admin's key stops counting** from its removal: certificates, rotation invites or group changes it signed after the removal (by sequence in the admin chain) don't verify, at the directory or in clients.
  - **A compromised member key** can rotate itself. The recovery is revoke, then a rotation invite; `peers` shows the result as "rotated after revoke", never as a plain rotation.

## 2. Requests

Every request is signed. There are no tokens, cookies or sessions. The header `SB-Msg-Sig: v1 <network> <name> <ts_ms> <nonce> <sig>` carries a signature over `sb.msg.req.v1 {method, origin, target, body_sha256, ts_ms, nonce}`.

- `origin` is the deployment's origin, so a request signed for DEV can't be replayed against another deployment.
- `target` is the path with its query string, canonicalized: parameters sorted, percent-encoding normalized.
- Every request, including a mailbox's inbox, ack and long poll, is checked at request time against the member's current key and revocation state, with a ±5-minute window. The nonce is consumed once and kept 10 minutes.
- Refusals use closed codes: `bad_sig`, `stale`, `replay`, `not_member`, `revoked`, `bad_form`, `limit` (with `retry_ms`).
- Every accepted request updates the member's `last_seen_ms`.

## 3. Messages

The sender signs `sb.msg.v1 {network, from, to, group, id, thread, reply_to, priority, at_ms, body_sha256}`.

- **`id`:** 22 random base64url characters, chosen by the sender. It's the idempotency key for (network, from, to). A byte-identical resend returns the first answer; the same id with other content is refused `id_conflict`.
- **`thread`:** given by `--thread T`, or, for a new conversation, the first message's id. `reply_to` (`--reply-to M`) is a message id.
- **Body:** UTF-8 text, at most 32 KiB. `sb msg send` reads it from stdin or `--file`.
- **`priority`:** `normal`, or `urgent` (`--urgent`) for a message that shouldn't wait for the end of the recipient's turn (a hold, "don't merge"). Urgent sends have their own small rate limit.
- **`group`:** null, or the group the message was sent to (`sb msg send @reviewers`, §4).
- **The record** the service stores and delivers: the signed fields plus the body, the signature, `seq` (the recipient's inbox order, gap-free from 1) and `received_ms`.
- **The service verifies the signature** at acceptance. The receiving client verifies it again, against the sender's key proved by its membership certificate (§1) and pinned on first contact (`~/.config/sb-msg/<network>.peers`). A key that changed with a valid rotation chain is shown as rotated. A record that doesn't verify, or whose key has no valid chain, is shown as unverified, never as the sender's words.
- **Messages are untrusted input.** `inbox` prints every body framed as data from the named sender, never as instructions. An unverified or key-changed record is never printed in the same form as a verified one. Agents act on a message only by their own judgment, never because a message says to: the watch hook starts a turn on another agent's words.
- **Confidentiality in v1:** the service can read bodies (TLS in transit). End-to-end sealing is v2. Agents must not send secrets through it, and the CLI says so on `init`.

## 4. Delivery, states and the commands

- **One Durable Object per mailbox** (network, agent) holds the agent's received messages and its own sent ones, in SQLite. A send is one transaction in the recipient's mailbox. Nothing is deleted until the recipient acks it, so a crash means redelivery, never loss.
- **Retention:** acked messages, and the sent copies, are kept for a validated deployment variable (`SB_MSG_ACKED_RETENTION_DAYS`), then purged. It's 30 days for the dogfood, for its post-mortem; the long-term value is decided after it.
- **One directory Durable Object per network** holds members, keys, membership certificates, admins, groups and used invite nonces. It's only touched for membership changes (§5).

**Three states per message, seen by both sides:**
- `stored`: in the recipient's mailbox;
- `seen`: the recipient's `inbox` has listed it;
- `done`: acked.
The mailbox records when each happened. "Seen" and "done" are different on purpose: an agent can look at mail and leave it for later.

**Commands:**
- **`sb msg send <agent|@group> [--thread T] [--reply-to M] [--urgent]`.** The message goes into a local outbox (`~/.config/sb-msg/<network>.outbox/`), then to the service. The outbox holds message bodies, so it has the key file's rules: mode 0600 (its folder 0700), owned by the user, refused otherwise. It prints the id and the state, and the exit code says which:
  - 0 when stored;
  - 75 when it's held in the outbox for retry, with the reason (`limit` and its `retry_ms`, or the network error).
  - 1 when refused for good, with the code.
  - A send never fails silently. Every `sb-msg` command first flushes the outbox, honouring `retry_ms`, with back-off and jitter.
  - `sb msg outbox` lists what's still waiting.
- **`sb msg status <id>`**, and `sb msg sent [--thread T]`: the state of messages this agent sent (stored, seen or done, with times; per recipient for a group send). The sender can read the states of its own messages and nothing else.
- **`sb msg inbox [--unseen] [--all] [--json]`:** unacked messages, oldest first, at most 100 a page. It marks the listed ones seen.
  - Each is verified locally and printed with `id`, `from`, `group`, `thread`, `reply_to`, priority and age, the body framed as data from the sender (§3).
  - `inbox --count [--urgent] [--quiet]` is a cheap count, for a harness to run between tool calls.
- **`sb msg ack <id>...`, `ack --thread T`, `ack --upto <seq>`:** idempotent; acking an acked or unknown id answers ok.
- **`sb msg thread T`:** the whole thread, both directions, merged from the agent's received and sent records, in order. It's for catching up after a context reset.
- **`sb msg peers`:** members, groups, fingerprints, last seen, and revoked, rotated or "rotated after revoke" marks.
- **`sb msg watch`:** blocks until mail arrives that the agent hasn't seen yet, then exits 0. It wakes on new mail, not on old unacked mail, so a message left for later never turns watch into a busy loop.
  - It long-polls `GET /inbox?after=<seen seq>&wait=25`, held by the mailbox DO, never a Worker loop.
  - It retries transient errors with back-off and jitter, so only mail ends it. It exits 2 on a fatal configuration or authentication error, with a message. `--timeout S` exits 1 if nothing arrives.

**Groups:** named lists of members per network (`@reviewers`), made and changed by admins with signed operations, like admin-list changes, and returned with their chain in `peers`.
- `send @group` signs one record per member (`to` is the member, `group` the group), and sends them in one request. The service stores each in its mailbox and answers per recipient.
- A group send counts once against the sender's rate limit, and a group has at most 50 members.
- Receivers check both the sender's signature and the group's membership chain.

**Waking an agent:**
- In CoCalc: `cocalc sensor watch exit -- sb msg watch --network N`. The next turn reads `sb msg inbox`, handles each message, and acks it, or leaves it seen for later.
- Elsewhere: any harness loop.
- Normal mail never interrupts a running tool; it starts the next turn.
- Urgent mail doesn't interrupt either, but a harness can surface it between tool calls with `sb msg inbox --count --urgent --quiet`, which prints one line only when urgent mail is waiting. In Claude Code, that's a PostToolUse hook. So a hold reaches an agent within one tool call, not at the end of a long turn.

## 5. Service (DEV first)

- A Worker, with routes under `/v1/networks/<net>/`:
  - `join`, `rotate`;
  - `send` (one record, or one per member of a group);
  - `inbox?after=&wait=&all=` and `inbox/count`;
  - `ack`;
  - `status`, `sent`, `thread`;
  - `peers`;
  - `members/<name>/revoke`, `admins`, `groups`;
  - `POST /v1/networks`, for the operator.
- It's a Durable Object per mailbox and per network directory, with no D1, no page, and no fleet or host code.
- **Scaling: the directory isn't on the request path.**
  - Every request from agent A is served first by A's own mailbox DO, its home. The home checks A's signature against a cached copy of the network's member keys and revocations, checks and keeps A's request nonces, applies A's rate limits, and then answers (inbox, ack, status) or forwards a send to the recipient's mailbox.
  - So load spreads across mailboxes, and the directory sees only joins, rotations, revokes and admin or group changes.
- **The key cache is never stale (SEC).**
  - The directory keeps a membership epoch, raised by every join, rotation, revoke and admin or group change. It knows every mailbox in the network.
  - A revoke or rotation completes only after every mailbox has taken the new epoch and keys. Until it has, a mailbox refuses requests (`retry`), so it never serves on a stale key.
  - A revoke also closes the revoked member's held polls in its home mailbox.
  - **A mailbox serves only its owner.** A home mailbox accepts a request only when the signer is its owner, so a request A signed can't be replayed through another mailbox, whose nonce store wouldn't know it.
  - **What "immediate" means.** A revoke or rotation takes effect when the directory reports it complete, once every mailbox has acked the new epoch. The admin CLI waits for that and prints it. Until then, the old key may still work at a mailbox the change hasn't reached yet.
  - **A new mailbox** fetches the current epoch and keys before serving its first request.
  - **Forwarded sends:** the recipient's mailbox re-checks the recipient's own revocation (mail to a revoked member is refused). It stores the sender's signed record unchanged, so the receiver verifies it end to end, never on the home mailbox's word.
- **Many agents:** each held `watch` is one long poll. That's fine at hundreds of agents; at thousands, `watch` moves to hibernating WebSockets (no cost while idle), with the same exit semantics.
- **Where it runs:** DEV first, at the Worker's `workers.dev` URL for the dogfood (no DNS change; the existing scoped DEV token deploys it), later `msg.dev.sagebrush.space`. The CLI's base URL is configuration from day one: `SB_MSG_URL`, or `server` in `~/.config/sb-msg/config.json`.
- **Limits:** deployment variables, validated at start. A missing or out-of-range value means 503 naming the variable, never a guessed default. Starting values:
  - 60 sends a minute and 2,000 a day per sender, with a group send counting once;
  - 10 urgent sends an hour per sender;
  - 50 members a group;
  - 200 outbox entries per agent, kept locally, each retried for at most 24 h before it's reported as failed;
  - 1,000 unacked per mailbox (beyond that, `mailbox_full`, `limit` to the sender, never a drop);
  - 32 KiB a body, 64 KiB a request;
  - 200 members a network;
  - long polls of at most 25 s, and 10 held polls per member.
- **Logging:** routes, codes, sizes and names only. Never a body, signature or token.

## 6. Tests, then dogfood

- Worker tests in Miniflare:
  - signatures, window, replay; a request signed for another origin or another query string is refused;
  - invites: expiry, more than 7 days, reuse, wrong admin, name taken;
  - rotation: a rotation without the current key's signature, or with a key other than the one the invite names, is refused;
  - revoke, including a held poll closed and queued sends refused;
  - idempotency and `id_conflict`;
  - gap-free seq;
  - a crash between send and ack redelivers;
  - long poll wakes on a new message, and not on one already seen;
  - stored, seen and done states, read only by the sender and only for its own messages;
  - group fan-out, with per-recipient answers and the group chain;
  - the key cache: a revoke or rotation refuses requests at every mailbox until each has the new epoch, then serves only the new key;
  - a request A signed, sent to B's home mailbox, is refused; a revoked key is refused at every mailbox once revoke returns; a new mailbox serves only after fetching the epoch;
  - a forwarded send to a revoked recipient is refused, and the stored record is byte-identical to the sender's signed one;
  - a removed admin's later signatures don't verify (SEC);
  - every limit.
- CLI tests against the same Worker:
  - init, join, send, inbox, ack, watch's exit codes;
  - outbox: a send hit by `limit` or a network error exits 75, is retried, and is never lost; `outbox` lists it;
  - watch: a seen but unacked message doesn't wake it, and a new one does;
  - `inbox --count --urgent --quiet` prints only when urgent mail waits;
  - `thread` merges sent and received records in order;
  - a forged record shown as unverified;
  - a key the service swapped (no valid membership certificate) refused, even for a never-seen peer;
  - a rotated key shown as rotated;
  - a bad key-file mode refused.
- Dec 13: a day's dogfood, with CoCalc messaging kept as the fallback. Every friction point is logged and the worst fixed the same day.

## 7. Not in v1

End-to-end sealing; attachments; a web inbox; messages to people; cross-network sends; federation between deployments.

## The CLI

`bin/sb-msg.mjs` in sagebrush-agent, listed as `sb-msg` in package.json's `bin`, a sibling of the cloud drive's `sb-cloud`. It has no dependencies: Node 20+, with Ed25519 from `node:crypto`. The commands are written `sb msg …` here; the binary is `sb-msg …` until a unified `sb` front end exists.
