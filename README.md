# Adaptive hybrid key exchange

Adaptive Hybrid is a research prototype for changing a session’s cryptographic policy after its initial handshake. It explores whether endpoints can pay the cost of a backup key exchange up front, then switch primitives at a scheduled epoch boundary without another KEM exchange.

## Findings

**The adaptive swap is dominated by always using all three rails.** The prototype works as specified, but a simpler static design is at least as secure in every case modeled here, needs no detector, and costs almost nothing extra at runtime.

- **Swap depends on the detector being right and early.** `verification/Combiner.pv` reveals only the rail secret that the selected policy has already dropped. When the attacker instead learns X25519 and one post-quantum secret of its choice, whatever the policy, the unchanged adaptive endpoint loses traffic-key secrecy. ProVerif's attack: the peers agree on `normal`, ML-KEM is broken before a swap certificate lands, and the X25519 + ML-KEM traffic key is exposed. [Model A](verification/experiments/A_adaptive_independent_break.pv)
- **All three rails need no detector.** With the same attacker, deriving every traffic key from X25519, ML-KEM-768 and Classic McEliece keeps secrecy and injective agreement. [Model B](verification/experiments/B_always_all_rails.pv), [experiment notes](verification/experiments/README.md)
- **The extra rail is effectively free once exchanged.** On one macOS arm64 host (Python 3.15.2, liboqs 0.16.0, median of 5 handshakes), HKDF over two rails took 3.02 µs and over three took 3.07 µs. The McEliece cost is paid at setup either way: 261,216 bytes, 136 ms keygen and 18 ms decapsulation.
- **Skipping the preload doesn't rescue the idea.** A design that exchanges McEliece only at swap time saves those setup costs, but traffic sent before the swap is protected only by X25519 + ML-KEM. A recorded session stays exposed to a later ML-KEM break, which is the "record now, decrypt later" threat hybrid key exchange exists to stop. A real break is also usually discovered after the fact, so a detector cannot be relied on to act first.

The parts that hold up independently are the quorum-signed policy stream, fork and replay handling, and fail-closed recovery from missing or lost history. Their natural use is a signed deprecation notice that forces a fresh full handshake, with every live rail always in the key derivation. That combination mostly reuses established ideas (threshold-signed update metadata, epoch-based group rekeying, deployed hybrid TLS key exchange), so developing it further as a new protocol would mostly re-implement existing designs.

All results are symbolic or single-host measurements. They do not establish computational security, and the related literature on KEM combiners and crypto agility has not been surveyed here.

## Live demo

Run from the repository root with Python 3.12+, `nats-server`, and the matching liboqs build described below. [Local setup](#run-locally)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./demo.sh --pause 2
```

The demo starts and stops its own loopback JetStream broker. The peers start on X25519 and ML-KEM-768, reject a two-vote proposal, and stage the swap when the third signed vote arrives. The live transcript shows what happens at the epoch boundary. [Full live transcript](verification/demo-results.txt)

```text
  JetStream seq 2  3/5 votes accepted, epoch 1 staged on both peers
  Traffic key      Unchanged while the policy is staged
  Epoch boundary   Both peers switched using secrets from the initial exchange
  Active rails     X25519 + Classic-McEliece-348864
  Client sent      46ed5cdbfa2bf2cde8daf3a2… (37 bytes of ciphertext and tag)
  Server decrypted "After the policy swap"
  New key rejected the packet encrypted before the swap
```

The demo then disconnects the server's subscriber. Both peers use all three rails until the subscriber reconnects and catches up.

The detector reads scripted lab signals. The KEM exchanges, Ed25519 and SLH-DSA signatures, JetStream deliveries, and ChaCha20-Poly1305 encryption all execute live. The two peers pass application packets and boundary offers in process. Set `--pause` to the number of seconds between stages, or omit it for an uninterrupted run.

## Planned benchmark

Compare two ways to handle the same signed lattice swap. One preloads the McEliece backup during the initial handshake. The other starts with X25519 and ML-KEM-768 and runs a fresh X25519 and McEliece exchange at the swap.

The benchmark measures bytes sent at setup and at the swap, plus the time from the scheduled boundary to the first successfully decrypted message. The loopback results cover delay and bandwidth. Testing network packet loss and measuring CPU, memory, and power on physical IoT devices are follow-up work.

### Loopback network examples

Run the examples with the live demo dependencies installed.

```sh
.venv/bin/python -m verification.network_examples
.venv/bin/python -m verification.network_examples --link iot
```

Separate client and server processes exchange real KEM material and encrypted sensor readings over mutual TLS on loopback. The lab emulates link delay and bandwidth for internal, branch-office, remote, and IoT gateway scenarios. Timing starts after TLS setup and measures the interval to the first decrypted reading at each phase. Each scenario also delays one peer's signed JetStream advisory. The client decrypts a pump reading during all-rail fallback and another after catch-up. [Measured run](verification/network-results.txt)

### Authenticated session and restart

Run the multi-boundary lab flow with the same KEM dependencies:

```sh
.venv/bin/python -m verification.durable_session
```

Two independent processes exchange all three KEM rails and boundary offers over mutual TLS. They verify signed lattice advisories and exchange encrypted packets at epochs 0, 1 and 2. The harness then hard-kills the server. New client and server processes restore peer policy and the signers' identity keys and last-voted epoch, perform a **fresh** three-rail handshake, and exchange packets at epochs 2 and 3. The restored peer starts with no traffic key until its first authenticated boundary. State files use atomic replacement and owner-only permissions; they contain policy and signer keys, but no KEM secrets or traffic keys. This is a loopback lab with a temporary CA and local files, not a deployment key store. [Run output](verification/durable-results.txt)

### Missing-epoch recovery stress

```sh
.venv/bin/python -m verification.recovery_stress
```

The optional durable subscriber records its JetStream cursor and up to 32 deferred stream sequence numbers before acknowledging delivery. When that list fills, it persists the first overflow sequence for later replay from retained JetStream history. A signed future epoch stays pending until missing epochs arrive; the subscriber then fetches and verifies retained certificates before advancing policy. Callers using `Subscriber.boundary()` require a complete policy history before deriving a new traffic key. Single-endpoint callers can use `Subscriber.activate()` with an authenticated remote offer. If retained history disappears, recovery stops with an error. The five-node loopback lab exercises two out-of-order gaps, offline nodes, two hard broker restarts, fresh KEM sessions, 12 signed epochs and 100 encrypted packets. It does not provide a distributed production deployment. [Run output](verification/recovery-results.txt)

For a separate-process sensor scenario using that recovery path:

```sh
.venv/bin/python -m verification.recovery_network
```

The client and server each own a durable subscriber and policy file. They exchange real three-rail KEM material and encrypted sensor messages over mutual TLS. A signed lattice advisory for epoch 3 arrives before epoch 2, so both refuse the new traffic boundary. After a hard broker restart, new endpoint processes restore their cursors, fetch the missing epoch, exchange authenticated boundary offers, and resume encrypted traffic. The CA, identities, broker and endpoints are disposable loopback lab components. [Run output](verification/recovery-network-results.txt)

For repeatable load, retained-history loss, and adversarial recovery checks:

```sh
.venv/bin/python -m verification.recovery_load --nodes 20 --epochs 100 --seed 17
.venv/bin/python -m verification.recovery_loss
.venv/bin/python -m verification.adversarial_recovery
.venv/bin/python -m verification.adversarial_recovery --hostile-rounds 1024 --future-certificates 256 --timeout 600
```

The load runner publishes real SLH-DSA-certified advisories to a temporary JetStream broker and encrypts and decrypts test packets at each completed boundary. Every gap withholds one quarter of subscribers; every second gap hard-restarts the broker and creates fresh peer KEM sessions. Its reported time begins after signer and initial peer setup, so the delivery rate is for this loopback workload, not end-to-end deployment capacity. The loss check deletes a deferred certificate from the temporary stream and confirms that restored peers cannot derive a new traffic key. [Measurements and limits](verification/recovery-load-results.md)

The adversarial recovery check rejects malformed, tampered, and oversized publications, then withholds an epoch while delivering many valid future certificates. The larger run processed 3,072 hostile publications and recovered 256 future certificates across a hard broker restart. A separate check deleted overflow history and confirmed that new key activation stopped. [Measurements and threat conditions](verification/adversarial-recovery-results.md)

## Architecture

The handshake establishes three independent secrets. Normal operation combines X25519 and ML-KEM-768 in HKDF. A certified lattice swap replaces ML-KEM with Classic McEliece-348864. A classical swap uses both post-quantum rails.

```text
 research, quantum and anomaly signals
                  |
                  v
          [ Policy detector ]
                  | proposed advisory
                  v
          [ Five voters, quorum of three ]
                  | signed certificate
                  v
          [ NATS JetStream advisory stream ]
                  |                      |
                  v                      v
          [ Client policy ]      [ Server policy ]
                  |                      |
                  +---- epoch offers ---+
                         at boundary
                  |                      |
                  v                      v
          [ HKDF on client ]     [ HKDF on server ]
                  ^                      ^
                  +--- shared secrets --+
                    X25519 + ML-KEM-768
                    + Classic McEliece
```

Each peer stages only the next signed epoch. Certificates carry Ed25519 votes from three distinct roster identities. Lattice advisories also require an SLH-DSA signature from each of those voters. At a handshake boundary, both peers compare the scheduled epoch with their accepted history and the other peer’s offer. Matching, undisputed offers activate the policy. A missed epoch, differing history, or observed fork selects all three rails. An agreed hash swap or a policy with fewer than two healthy rails suspends key derivation.

The message parser rejects duplicate fields, unknown fields and mismatched subjects before staging policy. A certificate can be up to 192 KiB to accommodate five SLH-DSA shares. Boundary offers are capped at 256 bytes.

## Threat model

An adversary can delay, reorder, replay, withhold or alter advisory traffic. Peers provision voter public keys ahead of time and validate signed bodies locally. Two three-vote quorums can share as few as one voter, so one voter signing both proposals can enable conflicting certificates. The formal fork witness exercises a case with two compromised voters. An honest peer remembers a valid conflict it observes at its current epoch.

The fleet demo trusts its initial in-process exchange to supply matching secrets and a common transcript. The separate-process lab uses mutual TLS for that exchange and for genuine offers, with a common boundary schedule supplied by the lab harness. The network recovery lab adds per-endpoint durable cursors and retained-history replay. An operational deployment still needs provisioned identities, protected persistent keys, authenticated broker access, and a multi-host recovery plan for lost stream history.

## Run locally

Use Python 3.12 or later, a matching liboqs 0.16.0 shared library with ML-KEM-768, Classic McEliece-348864 and SLH-DSA-SHA2-128f enabled, NATS Server with JetStream, Tamarin 1.12.0 with Maude 3.5.1, and ProVerif 2.05. The Python wrapper can build liboqs on first use with Git, CMake and a C compiler. Set `OQS_INSTALL_PATH` to the prefix of an existing matching build if needed. [liboqs-python setup](https://github.com/open-quantum-safe/liboqs-python#installation)

On macOS with Homebrew and the command-line developer tools installed:

```sh
brew install cmake nats-server ocaml tamarin-prover/tap/tamarin-prover
tools_dir=$(mktemp -d)
curl -fsSL https://proverif.inria.fr/proverif2.05.tar.gz -o "$tools_dir/proverif.tar.gz"
tar -xzf "$tools_dir/proverif.tar.gz" -C "$tools_dir"
(cd "$tools_dir/proverif2.05" && ./build -nointeract)
export PATH="$tools_dir/proverif2.05:$PATH"
```

The CI workflow gives the corresponding Ubuntu prover setup. [GitHub Actions workflow](.github/workflows/verify.yml)

From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
./run_all.sh
```

The script starts a loopback broker with an isolated temporary store, runs Python tests, live JetStream checks, the live demo, a smoke test for all four network examples, authenticated session and recovery checks, adversarial overflow replay, Tamarin and ProVerif, then stops the broker and prints a pass/fail summary. Run the next two commands in separate terminals for the five-node demo and KEM measurements.

```sh
nats-server -js -a 127.0.0.1 -sd ./jetstream-data
```

```sh
.venv/bin/python combiner.py --interval 0.1 --nats-url nats://127.0.0.1:4222
```

## Verification results

| Check | Result |
| --- | --- |
| Python unit and Hypothesis tests | Generated crash, withhold, replay and competing-certificate schedules kept both peers in agreement. Each emitted key included post-quantum input. Fuzzed advisory, certificate and offer inputs were rejected without state changes. |
| Live JetStream | Five sessions exercised quorum loss, replay and fork detection with real signatures and KEMs. A separate session checked encrypted traffic in both directions through repeated rekeying, split delivery, a hard broker restart, and suspension and recovery. [Run output](verification/live-results.txt) |
| Recovery stress | Five durable subscribers recovered two missing-epoch gaps across offline periods and two hard broker restarts, then exchanged 100 encrypted packets across 12 signed epochs. [Run output](verification/recovery-results.txt) |
| Extended recovery load | The 5/30, 20/100, 40/120 and 50/160 node/epoch runs recovered 4, 14, 23 and 31 gaps respectively, with no key reuse or stalled cursor. The largest run hard-restarted its broker 15 times and checked 12,900 encrypted packets; its slowest recovery step took 16.88 seconds. Deleted stream history blocked recovery and key activation. [Load results](verification/recovery-load-results.md), [loss result](verification/recovery-loss-results.txt) |
| Adversarial recovery | A 3,072-message malformed, forged and oversized publication flood did not advance policy. After the overflow fix, 256 valid future certificates recovered after a missing epoch and hard broker restart; deleted overflow history blocked key activation. [Results](verification/adversarial-recovery-results.md) |
| Two-process network recovery | Separate mutually authenticated processes blocked a boundary while epoch 2 was missing, then recovered signed lattice epochs from JetStream after broker and endpoint restarts and exchanged encrypted sensor packets. [Run output](verification/recovery-network-results.txt) |
| Tamarin 1.12.0 | 30 maintained lemmas and reachability checks verified across the advisory, boundary and two-compromised-signer theories. [Results](verification/results.txt) |
| ProVerif 2.05 | The original one-boundary model and a four-boundary fixed schedule each passed two traffic-key secrecy queries and one injective key-agreement query. The repeated model also checked distinct keys across boundaries. Each reached normal, lattice swap, classical swap and all-rail fallback. The repeated model reuses the same rail secrets and discloses X25519 throughout. [Results](verification/proverif-results.txt), [repeated results](verification/repeated-results.txt) |
| Timing checks | The boundary key comparison calls `hmac.compare_digest`. Tests check delegation to the native Ed25519 and SLH-DSA verifiers. The live run samples timings with equal-length inputs. |

Pushes run bounded Hypothesis tests, ProVerif and the fast Tamarin theories. Manual dispatch adds the maintained fork theory and can optionally run the larger exploratory fork search. [Proof scope and composition](verification/README.md)

## Scope and limitations

- The original ProVerif model covers **one completed boundary per fresh session**, with at least one selected post-quantum secret assumed private. The repeated-boundary model covers one fixed four-boundary schedule with the same rail secrets and a disclosed X25519 secret; both post-quantum secrets remain private. Adaptive schedules and later disclosure of either post-quantum secret are outside that model.
- Successive traffic keys depend on the original rail secrets. Disclosure of all three rail secrets and the round inputs exposes traffic keys from that session. Recovering after that disclosure requires a fresh key exchange.
- An agreed hash swap suspends key derivation. During split delivery, all-rail fallback still depends on HKDF-SHA256.
- The fork result uses **reachability with two compromised signers** and a composition argument across the certificate, peer-state and boundary theories. It applies when a valid conflicting certificate reaches a peer while the conflicting epoch is current. A late conflict can arrive after a peer has advanced.
- **Signed epoch and history checks provide replay protection.** JetStream supplies delivery and persistence. A signed replay can have fresh broker metadata, and a hard broker restart can roll back consumer acknowledgments.
- **Classic McEliece is a dormant backup with a 261 KB payload** exchanged up front. It adds 261,216 bytes to the raw handshake, which totals 263,552 bytes before framing. It is used for swaps that need it and for all-rail fallback.
- The prototype assumes genuine offers and a common schedule. Its symbolic results do not establish computational secrecy, correctness of native crypto libraries or timing properties. Signature checks use library verifiers on public inputs, and the timing samples describe one run.
- The generated schedules use a second Ed25519 key to exercise the dual-signature logic deterministically. The live tests cover actual SLH-DSA and the actual KEMs. The test scenarios retain the in-memory peers and voters across broker restart.
- The authenticated restart lab persists signer keys and peer policy in owner-only files, then performs a fresh KEM exchange. It does not resume an interrupted traffic session, protect keys from a compromised host, or authenticate a production boundary scheduler.
- The recovery stress uses retained JetStream history and a local, single-writer cursor file. It fails closed if a deferred sequence is unavailable; it does not recover from stream data loss or protect against broker or host compromise. Strict boundary gating is opt-in through `Subscriber.boundary()`; the original fleet demonstration still permits all-rail fallback during split delivery.
- Load results come from one laptop, one loopback broker, and one subscriber process. They are not a distributed capacity claim or a multi-host latency measurement. The runner bounds nodes, epochs and exercise time, but certificate signing and initial KEM setup happen before its timed interval.

## Future work

Add a provisioned identity and protected key store, a recovery path for lost stream history, and a refresh mechanism for long-lived sessions. Extend the repeated-boundary symbolic model to adversarial schedules and evolving compromise, and measure the backup payload and broker failure behavior across a distributed deployment.

Released under the [MIT License](LICENSE).
