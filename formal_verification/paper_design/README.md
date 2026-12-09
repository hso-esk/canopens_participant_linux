# Paper-design checks

These models check the protocol **as described in the journal paper** (CANopenS paper v2.2, revision v3.1). They do **not** check the v1.44 implementation in this repository.

The paper's design:
- a data-plane nonce of 64-bit timer ‖ 16-bit CAN ID field ‖ 16-bit salt, extended by 4 salt bytes for Ascon
- a key epoch of 2^24 ticks
- a 32-bit Communication Key Derivation Salt (csalt) in a 96-bit KDF salt

The v1.44 implementation uses a 16-byte pre-shared salt and a different layout. The models in the parent directory follow the implementation.

| File | Tool | What it covers | Paper section |
|---|---|---|---|
| `nonce_uniqueness_proof.c` | CBMC | Nonce injectivity under the identifier mapping | V-D, Nonce Uniqueness Argument |
| `data_plane_computational.ocv` | CryptoVerif | Group data plane, computational authenticity and payload secrecy | V-D, VI-D |
| `sync_restart_bound.py` | Python (exact fractions, Monte Carlo) | Sync role restart, key/nonce repetition bound | V-D, Timer Sync Role Restart |
| `run_paper_design.sh` | all | Runs everything, including the mutation checks | |

Tested with CBMC 6.11.0, CryptoVerif 2.13 and Python 3. Run:

```bash
formal_verification/paper_design/run_paper_design.sh
# CryptoVerif library: CRYPTOVERIF_LIB=<dir>/default (default: /opt/cryptoverif/default)
```

## 1. Nonce uniqueness (CBMC)

**Identifier mapping checked:**
- 11-bit data identifiers (≤ 0x7FF).
- The Sync Time broadcast, truncated to the low 16 bits of its 29-bit ID, with mt = CPMT_SYNC = 9 in bits 15..8 and reserved bits 6..0.
- The Secure Heartbeat, truncated the same way, with mt = CPMT_HB = 10 and the Participant ID in bits 6..0.
- Bit 7, priority and the participant-state bits 23..16 are nondeterministic. SPsec302 shows bit 7 = 1 for the heartbeat in the figure but says 0 in the text, and the result holds either way.

**Proved for all inputs (bit-precise, no loops left unwound):**
- Equal 96-bit nonces under the same key imply the same timer value and the same sender channel: the same data ID, the Sync role, or the heartbeat of the same Participant.
- The Ascon 128-bit extension keeps this property.
- Control identifiers never fall into the data range (field > 0x7FF).

**Mutations, each of which makes CBMC fail as expected:**
- data IDs with 29 bits (`-DMUT_DATA29`)
- a heartbeat message type below 8 (`-DMUT_HB_MT=7`)
- an 8-bit ID field (`-DMUT_ID8`)

This is a check of the construction. It is not a check of the implementation's nonce builder, which follows v1.44.

## 2. Data plane, computational (CryptoVerif)

**Model:**
- Seed Key → per-epoch Communication Key `kdf(seed, epoch)`, with kdf a PRF (the public csalt is part of the epoch input).
- Nonce-based AEAD, IND-CPA and INT-CTXT (`AEAD_nonce`).
- The adversary chooses nonces, identifiers and timing. An honest sender refuses to reuse a nonce under one epoch key, which is the sender obligation of part 1.
- Receivers accept every frame that verifies, including replays. The acceptance window is not modeled.
- Group members are honest. Member injection (T7) and Sync impersonation (T8) are the documented group-level limits and are out of scope.

**Results ("All queries proved"):**
- Authenticity (non-injective, `Accepted ⇒ Sent`): Adv ≤ Pprf(NE) + NE · Pencctxt(NS, NR, …)
- Payload secrecy (left-or-right bit): Adv ≤ 2 Pprf(NE) + 2 NE · Pencctxt(…) + 2 NE · Penc(NS, …)

NE is the number of epochs, NS the encryptions per epoch, NR the decryptions per epoch.

**Mutations, each expected to be not provable:**
- Without the sender's nonce-reuse refusal, neither query is provable.
- Injective agreement is not provable, because a replay inside the window is accepted by design (threat T3).

**What the bound means for the 64-bit tag.** CryptoVerif never sees the tag length. It enters only through Pencctxt, the INT-CTXT advantage per epoch key with NR forgery attempts. The figures below are an **analytical instantiation**, not part of the CryptoVerif proof. They use n ≤ 6 blocks per frame and NR equal to all decryptions in one epoch: 3×10^6 to 1.7×10^7 for typical traffic, and 2.13×10^9 in the paper's worst case.

| AEAD (64-bit tag) | Forgery term per attempt | Pencctxt per epoch, typical | Pencctxt per epoch, worst case |
|---|---|---|---|
| AES-GCM | n·2^-64 (SP 800-38D App. B) | 9.8×10^-13 to 5.5×10^-12 | 6.9×10^-10 |
| Ascon-AEAD128 | ≈ 2^-64 (Chakraborty et al., D/2^min(τ,c) term) | 1.6×10^-13 to 9.2×10^-13 | 1.2×10^-10 |
| ChaCha20-Poly1305, first 8 tag bytes | ≤ n/2^38, the only bound that follows from RFC 8439's n/2^102 for the full tag | 6.5×10^-5 to 3.7×10^-4 | 4.7×10^-2 |

AES-GCM and Ascon give a negligible bound. For truncated ChaCha20-Poly1305, the provable term is 2^26 times larger, and in the worst case it is no longer negligible. This is where ChaCha20-Poly1305 fails: there is no published bound for a truncated Poly1305 tag. The paper keeps ChaCha20-Poly1305 only as an engineering option without a proven 64-bit bound (Section VI-D).

The ChaCha20 figure is our own reduction. It takes the union over the 2^64 full-tag differences that agree in the low 64 bits. It depends on keeping the first (low) 8 tag bytes, which is what `crypto_backend_wolfssl.c` does.

## 3. Sync restart bound (exact recomputation)

**Inputs from the paper:**
- 2^40 epochs
- a random timer start and a fresh 32-bit csalt at every Sync power-up
- 10^3 restarts

**Input the paper does not state in that paragraph:** consumed epochs = lifetime / epoch length with a **20-year** lifetime, the lifetime used elsewhere in Section VI-D. This is the only input that reproduces the figures.

**Results:**
- All four figures reproduce: 8.0×10^-17 at 1 Mbps, 6.3×10^-16 at 8 Mbps, 6.3×10^-13 over 10^3 restarts, and 1.2×10^-4 for the cruder birthday bound.
- A Monte Carlo on scaled models (8 to 10-bit epochs, 2 to 4-bit salts) matches the per-restart formula (L/2^T)·2^-S within 1.1 sigma.

**Findings for the paper (reported, not changed):**
- The exact values are 6.37×10^-16 and 6.37×10^-13. "At most 6.3×10^-16 / 6.3×10^-13" is rounded down, and 6.4 would be the safe rounding.
- "Neither figure scales with timer resolution or deployment lifetime": the per-restart and cumulative figures scale linearly with both, because the consumed epochs grow with lifetime and shrink with epoch length. Only the crude birthday bound (1.2×10^-4) is independent of both.

**The probability argument stays analytical.** A symbolic model (ProVerif or Tamarin) could only show the structural part: fresh salts never collide symbolically. So none was added.
