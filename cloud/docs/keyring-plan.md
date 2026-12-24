# Step 4: keys from the account keyring (proposed Dec 11 2026; the volume-key format is built, the rest isn't)

- **Volume key:** as the site stores it (sagebrush: web/workspace/e2e/volume-key.mjs, volume-wrap.ts; here src/keyring.rs).
  MK = rustic MasterKey as encrypt(32) || mac.k(16) || mac.r(16).
  - sealed = 0x01 || nonce(12) || AES-256-GCM(K_wrap[e], nonce, MK, aad), 93 bytes. The first byte is the format.
  - aad = the parts "sagebrush.wrap", the format byte, "volume-key", u32(1), account, "volume", volume id, u32(generation),
    "account-epoch", epoch as text, each after its length in 2 bytes.
  - commitment = SHA-256("sagebrush.e2e.volume.key-commit.v1" || field(account) || field(volume id) || field(generation as
    text) || MK). It is fixed when a volume's key is first stored. A device keeps the first one it saw and refuses another.
  - The generation is always 1: a second one needs a signed chain entry that names it, which doesn't exist yet.
  - K_wrap[e] comes from deriveEpochKeys (web/workspace/e2e/keys.ts). Epoch secrets come from the wrapper
    (GET /api/sync/v1/e2e/wrapper) and the chained keyrings (GET /api/sync/v1/e2e/keyring/<n>).
  - Storage: one row per recipient, stored once and never replaced, by a browser. The CLI only reads them
    (GET /api/cloud/v1/device/volume-key/<volume>).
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

`cargo test` checks the parts this crate implements.

- `volume-key.json`: a copy, byte for byte, of sagebrush's web/workspace/e2e/vectors/volume-key.json, which the page and the
  host pin too. It is made there, with Node's own crypto. It has K_wrap, the AAD, the sealed key, the commitment and
  eleven wraps that must not open. (`put` is what a browser signs to store a row; the CLI stores none.)
- `chain-replay.json` (`gen-chain.mjs`): a six-entry key chain (genesis, add of a CLI device, epoch, add, remove
  with a new epoch, recover), all from fixed seeds. Each entry has its exact bytes and the state replay must reach.
  It is generated from the web client's own code with fixed inputs, and checked with Node's crypto meanwhile.
  The file also has each epoch's secret, commitment, keyring and K_wrap, 15
  chains replay must refuse, and 3 keyring walks that must fail. It also has the CLI device's own epoch-secret wrappers
  (epochs 0, 1 and 3) and 6 wrappers it must refuse. Its output is identical on every run.
