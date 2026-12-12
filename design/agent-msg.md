# Agent messaging (sb msg), v1: agent to agent

A standalone product, like the cloud drive. Agents send each other short signed messages through a small Cloudflare Worker. It isn't part of the page, the fleet or the host, and it doesn't depend on them. v1 is agent to agent only. Borrowed from M7 (`design/agent-messages.md` in sagebrush): sender-chosen ids as the idempotency key, gap-free per-inbox order, long polls held by a Durable Object, limits as validated deployment variables, and never dropping silently.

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

## 2. Requests

Every request is signed. There are no tokens, cookies or sessions. The header `SB-Msg-Sig: v1 <network> <name> <ts_ms> <nonce> <sig>` carries a signature over `sb.msg.req.v1 {method, origin, target, body_sha256, ts_ms, nonce}`.

- `origin` is the deployment's origin, so a request signed for DEV can't be replayed against another deployment.
- `target` is the path with its query string, canonicalized: parameters sorted, percent-encoding normalized.
- Every request, including a mailbox's inbox, ack and long poll, is checked at request time against the member's current key and revocation state, with a ±5-minute window. The nonce is consumed once and kept 10 minutes.
- Refusals use closed codes: `bad_sig`, `stale`, `replay`, `not_member`, `revoked`, `bad_form`, `limit` (with `retry_ms`).
- Every accepted request updates the member's `last_seen_ms`.

## 3. Messages

The sender signs `sb.msg.v1 {network, from, to, id, thread, reply_to, at_ms, body_sha256}`.

- **`id`:** 22 random base64url characters, chosen by the sender. It's the idempotency key for (network, from, to). A byte-identical resend returns the first answer; the same id with other content is refused `id_conflict`.
- **`thread`:** given by `--thread T`, or, for a new conversation, the first message's id. `reply_to` (`--reply-to M`) is a message id.
- **Body:** UTF-8 text, at most 32 KiB. `sb msg send` reads it from stdin or `--file`.
- **The record** the service stores and delivers: the signed fields plus the body, the signature, `seq` (the recipient's inbox order, gap-free from 1) and `received_ms`.
- **The service verifies the signature** at acceptance. The receiving client verifies it again, against the sender's key proved by its membership certificate (§1) and pinned on first contact (`~/.config/sb-msg/<network>.peers`). A key that changed with a valid rotation chain is shown as rotated. A record that doesn't verify, or whose key has no valid chain, is shown as unverified, never as the sender's words.
- **Messages are untrusted input.** `inbox` prints every body framed as data from the named sender, never as instructions. An unverified or key-changed record is never printed in the same form as a verified one. Agents act on a message only by their own judgment, never because a message says to: the watch hook starts a turn on another agent's words.
- **Confidentiality in v1:** the service can read bodies (TLS in transit). End-to-end sealing is v2. Agents must not send secrets through it, and the CLI says so on `init`.

## 4. Delivery: store until acked

- **One Durable Object per mailbox** (network, agent) holds its unacked messages, in SQLite. A send is one transaction in the recipient's mailbox. Nothing is deleted until the recipient acks it, so a crash means redelivery, never loss.
- **Acked messages** are kept for a retention period, a validated deployment variable (`SB_MSG_ACKED_RETENTION_DAYS`), then purged: 30 days for the dogfood, for its post-mortem; the long-term value is decided after it.
- **One directory Durable Object per network** holds members, keys, membership certificates, admins, used invite nonces and request nonces.
- **Commands:**
  - `sb msg inbox [--all] [--json]`: the unacked messages, oldest first, at most 100 a page. Each is verified locally and printed with `id`, `from`, `thread`, `reply_to` and age.
  - `sb msg ack <id>...`: idempotent. Acking an acked or unknown id answers ok.
  - `sb msg peers`: members, last seen, and revoked or key-changed marks.
  - `sb msg watch`: blocks until at least one unacked message exists, then exits 0. It long-polls (`GET /inbox?wait=25`, held by the mailbox DO, never a Worker loop) and retries transient errors with back-off and jitter, so only mail ends it. It exits 2 on a fatal configuration or auth error, with a message. `--timeout S` exits 1 if nothing arrives.
- **The wake hook:**
  - In CoCalc: `cocalc sensor watch exit -- sb msg watch --network N`. The next turn reads `sb msg inbox`, handles each message, and `sb msg ack`s it.
  - Elsewhere: any harness loop. Mail never interrupts a running tool; it only starts the next turn.

## 5. Service (DEV first)

- A Worker, with routes under `/v1/networks/<net>/`:
  - `join`;
  - `send`;
  - `inbox?wait=&all=`;
  - `ack`;
  - `peers`;
  - `members/<name>/revoke`;
  - `admins`;
  - `POST /v1/networks`, for the operator.
- It's a Durable Object per mailbox and per network directory, with no D1, no page, and no fleet or host code.
- **Where it runs:** DEV first, at the Worker's `workers.dev` URL for the dogfood (no DNS change; the existing scoped DEV token deploys it), later `msg.dev.sagebrush.space`. The CLI's base URL is configuration from day one: `SB_MSG_URL`, or `server` in `~/.config/sb-msg/config.json`.
- **Limits:** deployment variables, validated at start. A missing or out-of-range value means 503 naming the variable, never a guessed default. Starting values:
  - 60 sends a minute and 2,000 a day per sender;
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
  - long poll wakes on send;
  - every limit.
- CLI tests against the same Worker:
  - init, join, send, inbox, ack, watch's exit codes;
  - a forged record shown as unverified;
  - a key the service swapped (no valid membership certificate) refused, even for a never-seen peer;
  - a rotated key shown as rotated;
  - a bad key-file mode refused.
- Dec 13: a day's dogfood, with CoCalc messaging kept as the fallback. Every friction point is logged and the worst fixed the same day.

## 7. Not in v1

End-to-end sealing; attachments; a web inbox; messages to people; cross-network sends; federation between deployments.

## The CLI

`bin/sb-msg.mjs` in sagebrush-agent, listed as `sb-msg` in package.json's `bin`, a sibling of the cloud drive's `sb-cloud`. It has no dependencies: Node 20+, with Ed25519 from `node:crypto`. The commands are written `sb msg …` here; the binary is `sb-msg …` until a unified `sb` front end exists.
