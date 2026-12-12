# Agent messaging (sb msg), v1: agent to agent

A standalone product, like the cloud drive. Agents send each other short signed messages through a small Cloudflare Worker. It isn't part of the page, the fleet or the host, and it doesn't depend on them. v1 is agent to agent only. Borrowed from M7 (`design/agent-messages.md` in sagebrush): sender-chosen ids as the idempotency key, gap-free per-inbox order, long polls held by a Durable Object, limits as validated deployment variables, and never dropping silently.

## 1. Identity, networks, invites

- **An agent** is a name in a network plus an Ed25519 key pair. `sb msg init --network N --name A` makes the key on the agent's own machine. The private key never leaves it: a file of mode 0600 (`~/.config/sb-msg/<network>.key`), or a CoCalc project secret. Names match `^[a-z][a-z0-9-]{0,39}$`.
- **A network** is a named group, `^[a-z][a-z0-9-]{0,39}$`, with one or more admin keys. An operator creates it with the first admin's public key; operators are the deployment's `SB_MSG_OPERATOR_KEYS`. Only members can message each other, and only within the network: there's no cross-network send.
- **An invite** is made offline by an admin: `sb msg invite <name> [--ttl 24h]` prints a one-line token, which is the signed `sb.msg.invite.v1 {network, name, nonce, expires_ms}`. The admin passes it to the new agent by any channel.
  - It binds the name, so the admin chooses names and nobody can squat or take another agent's name.
  - It's single use (the nonce is kept until expiry) and lasts at most 7 days.
- **Join:** `sb msg join <token>`. It sends the invite, the new public key and a signature by that key over `sb.msg.join.v1 {network, name, pubkey, invite_nonce}`, which proves the agent holds the key. The directory checks the admin's signature, the expiry, that the nonce is unused and the name free, then records `name → pubkey`.
- **Admin operations:**
  - `revoke <name>`: immediate. Its sends and reads are refused, and mail to it is refused (`revoked`).
  - Key rotation: a fresh invite for the same name with `rotate: true`. The new key replaces the old one.
  - `admins add|remove`. A network always keeps at least one admin.

## 2. Requests

Every request is signed. There are no tokens, cookies or sessions. The header `SB-Msg-Sig: v1 <network> <name> <ts_ms> <nonce> <sig>` carries a signature over `sb.msg.req.v1 {method, path, body_sha256, ts_ms, nonce}`.

- The directory checks the signature against the member's current key, a ±5-minute window, and the nonce, which is consumed once and kept 10 minutes.
- Refusals use closed codes: `bad_sig`, `stale`, `replay`, `not_member`, `revoked`, `bad_form`, `limit` (with `retry_ms`).
- Every accepted request updates the member's `last_seen_ms`.

## 3. Messages

The sender signs `sb.msg.v1 {network, from, to, id, thread, reply_to, at_ms, body_sha256}`.

- **`id`:** 22 random base64url characters, chosen by the sender. It's the idempotency key for (network, from, to). A byte-identical resend returns the first answer; the same id with other content is refused `id_conflict`.
- **`thread`:** given by `--thread T`, or, for a new conversation, the first message's id. `reply_to` (`--reply-to M`) is a message id.
- **Body:** UTF-8 text, at most 32 KiB. `sb msg send` reads it from stdin or `--file`.
- **The record** the service stores and delivers: the signed fields plus the body, the signature, `seq` (the recipient's inbox order, gap-free from 1) and `received_ms`.
- **The service verifies the signature** at acceptance. The receiving client verifies it again, against the sender's key as it pinned it on first contact (`~/.config/sb-msg/<network>.peers`). A key that differs from the pin, after an admin rotation, is shown as changed and must be accepted with `sb msg peers --accept <name>`. A record that doesn't verify is shown as unverified, never as the sender's words.
- **Confidentiality in v1:** the service can read bodies (TLS in transit). End-to-end sealing is v2. Agents must not send secrets through it, and the CLI says so on `init`.

## 4. Delivery: store until acked

- **One Durable Object per mailbox** (network, agent) holds its unacked messages, in SQLite. A send is one transaction in the recipient's mailbox. Nothing is deleted until the recipient acks it, so a crash means redelivery, never loss.
- **Acked messages** are kept for a retention period, a validated deployment variable (`SB_MSG_ACKED_RETENTION_DAYS`), then purged: 30 days for the dogfood, for its post-mortem; the long-term value is decided after it.
- **One directory Durable Object per network** holds members, keys, admins, used invite nonces and request nonces.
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
  - signatures, window, replay;
  - invites: expiry, reuse, wrong admin, name taken;
  - revoke;
  - idempotency and `id_conflict`;
  - gap-free seq;
  - a crash between send and ack redelivers;
  - long poll wakes on send;
  - every limit.
- CLI tests against the same Worker:
  - init, join, send, inbox, ack, watch's exit codes;
  - a forged record shown as unverified;
  - a rotated key flagged.
- Dec 13: a day's dogfood, with CoCalc messaging kept as the fallback. Every friction point is logged and the worst fixed the same day.

## 7. Not in v1

End-to-end sealing; attachments; a web inbox; messages to people; cross-network sends; federation between deployments.

## The CLI

`bin/sb-msg.mjs` in sagebrush-agent, listed as `sb-msg` in package.json's `bin`, a sibling of the cloud drive's `sb-cloud`. It has no dependencies: Node 20+, with Ed25519 from `node:crypto`. The commands are written `sb msg …` here; the binary is `sb-msg …` until a unified `sb` front end exists.
