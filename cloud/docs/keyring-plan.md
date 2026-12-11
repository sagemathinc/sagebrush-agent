# Step 4: keys from the account keyring (proposed Dec 11 2026; not built, not security-reviewed)

- **Volume key:** the doc-CEK pattern (web/workspace/e2e/doc-cek.ts) with a 64-byte payload. MK = rustic MasterKey as
  encrypt(32) || mac.k(16) || mac.r(16).
  - wrapped = nonce(12) || AES-256-GCM(K_wrap[e], nonce, MK, aad), 92 bytes.
  - aad = LABELS.volumeKeyWrap ("sagebrush.e2e.volume.key-wrap.v1") || field(account) || field(volume) ||
    field(keyId) || u64(epoch).
  - K_wrap[e] comes from deriveEpochKeys (web/workspace/e2e/keys.ts). Epoch secrets come from the wrapper
    (GET /api/sync/v1/e2e/wrapper) and the chained keyrings (GET /api/sync/v1/e2e/keyring/<n>).
  - Storage: PUT/GET /api/sync/v1/e2e/volume-key/<volume>; account DO rows (volume, key_id, epoch, wrapped).
    First-write-wins per (volume, key_id); rewrap only for a newer epoch.
- **CLI (mine):** a Rust port of chain replay (core/chain.mjs), epoch-key derivation and AES-GCM unwrap, pinned by
  the vectors in web/workspace/e2e.
- **Headless device:** the #3280 second-device enrollment (enroll-mailbox.ts, enroll-wire.ts).
  - Its own Ed25519 + X25519 keys and a short code, approved by an existing device.
  - At rest: the OS keychain where there is one, else a 0600 file under ~/.config/sagebrush/device/
    (O_EXCL|O_NOFOLLOW), or a mounted secret in a container. Never env or argv. This needs a SEC ruling.
- **Removal:** a new epoch. The CLI replays the chain on each start; if removed (or the chain forked), it deletes its
  device key, cached epoch secrets and unwrapped MK, and refuses to run. No rekey (SEC Q8: R2 credentials end in
  15/60 min). After a removal, the remaining devices PUT rewraps under the new epoch.
- **Split:** the server routes and storage are a separate PR in the web app; this repository gets the CLI side.
  SEC + Codex review both.

## Test vectors (`vectors/`)

Both files are generated from the web client's own code with fixed inputs, and independently checked with Node's
crypto while being generated. `cargo test` checks the parts this crate implements.

- `volume-key-wrap.json` (`gen-volume-key.mjs`): K_wrap, the AAD, the wrap, failure cases, and name limits.
- `chain-replay.json` (`gen-chain.mjs`): a six-entry key chain (genesis, add of a CLI device, epoch, add, remove
  with a new epoch, recover), all from fixed seeds. Each entry has its exact bytes and the state replay must reach.
  The file also has each epoch's secret, commitment, keyring and K_wrap, a volume-key wrap under the last epoch, 15
  chains replay must refuse, and 3 keyring walks that must fail. It also has the CLI device's own epoch-secret wrappers
  (epochs 0, 1 and 3) and 6 wrappers it must refuse. Its output is identical on every run.
