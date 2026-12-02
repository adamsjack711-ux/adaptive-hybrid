# Experiment: adaptive swap vs. always using all three rails

`Combiner.pv` reveals every rail secret except the post-quantum secret that the
chosen mode still uses. That assumes the detector is always right and always
early: the rail that breaks is one the policy has already dropped.

These two variants keep `Combiner.pv`'s endpoint logic and change only the
attacker: it learns X25519 and **one post-quantum secret of its choice**,
whatever policy the peers selected.

| Model | Endpoint key derivation | Traffic-key secrecy | Agreement |
| --- | --- | --- | --- |
| `A_adaptive_independent_break.pv` | Unchanged (normal / swapped / classicalBreak / allRails) | **false** | true |
| `B_always_all_rails.pv` | Always `hkdf((x,l,c), ...)` | **true** | true |

Attack found against A: the peers agree on `normal` (X25519 + ML-KEM-768),
ML-KEM is broken before a swap certificate lands, and the traffic key
`hkdf((x,l), ...)` is exposed. B keeps the traffic key secret no matter which
post-quantum rail breaks.

So in this symbolic model, deriving from all three rails is strictly
stronger than the adaptive swap and needs no detector. The McEliece secret is
already exchanged at setup, so the only extra runtime cost is hashing 32 more
bytes in HKDF. Like the other ProVerif results, this does not establish
computational security.

Run with ProVerif 2.05:

```sh
proverif verification/experiments/A_adaptive_independent_break.pv | grep RESULT
proverif verification/experiments/B_always_all_rails.pv | grep RESULT
```

These models are not part of CI. Model A is expected to fail its secrecy
queries.
