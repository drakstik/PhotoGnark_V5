# PhotoGnark

A Go implementation of **PhotoProof** [1] using [Gnark](https://docs.gnark.consensys.io/) zk-SNARKs.

PhotoProof lets a viewer check that an image came from a trusted ("secure") camera and was changed only by *permissible transformations* (for example contrast adjustment), without learning the original image or the editing details.

Started as a final project for CMU 15-799 (Security for Software and Hardware Systems), proposed by Assistant Professor Wenting Zheng, and presented at the Africa Cyber Defense Forum 2025, Kigali.

## Definitions

- **Secure camera:** signs every image it captures with its secret key. Its public key is the root of trust.
- **Original image:** an image signed by the secure camera.
- **Permissible transformation:** an edit the administrator allows, defined as a check in the circuit.
- **Authentic image:** an image that is the result of permissible transformations applied to an original image.

## What a proof says

For a shown image `I`, the proof states:

> "I know an image `I_in` signed by the camera, such that `I` is the result of exactly one permissible transformation applied to `I_in`."

| Value | Visibility | Notes |
|---|---|---|
| `Digest_out` = hash of `I` | public | The verifier computes it from the image it is shown |
| `AdminPK` (camera public key) | public | Part of the verifying keys |
| `I_in`, `I` pixels | secret | |
| Camera signature | secret | Checked inside the circuit |
| Which transformation, its parameters | secret | |

Because the signature is checked inside the circuit, the original image's hash is never revealed. This restores the zero-knowledge property the paper had to relax (its Section V-F).

## Design

### Images and hashing (`image/`)

- An image is `N×N` pixels of `[R, G, B]` bytes plus `P` provenance slots.
- A pixel's location is its index in the array (`i = y*N + x`). It is fixed when the circuit is compiled and is not part of the witness.
- **Packing:** 10 pixels (24 bits each, 240 bits total) fit in one BN254 scalar field element. All 10 provenance slots (8-bit name, 16-bit budget) fit in one more element.
- **Hash:** Poseidon2 (Merkle-Damgard, default BN254 parameters) over the packed elements, computed the same way in circuit (`Fr_ImageHash`) and out of circuit (`ImageHash`). It replaced MiMC because image hashing is ~78% of the circuit, and Poseidon2 costs ~40% less per element.
- **Range checks:** every channel and provenance name is checked to be 8 bits, and every budget 16 bits, inside the circuit. Without this, `(G, B)` and `(G-1, B+256)` would pack to the same value.

### Circuit (`photoproof/photognark.go`)

1. Hash `Img_in` and `Img_out` (once each).
2. `hash(Img_out) == Digest_out`.
3. EdDSA-verify the camera signature on `hash(Img_in)`.
4. Exactly one transformation flag is set, and that transformation's `Check` returns 1:
   `sum(flag) == 1` and `sum(flag * ok) == 1`.

Every `Check` runs for every proof (circuits have no `if`). A `Check` may *assert* only facts an honest prover can always satisfy, such as parameter ranges. Whether the output matches the input is *returned* as 0/1.

### Transformations

| Name | Rule | Budget |
|---|---|---|
| Identity | output = input (equal hashes) | none |
| Contrast/brightness | `y = clamp(floor(Alpha·x/256) + β, 0, 255)`, `α = Alpha/256 ∈ [0, 256)`, `β ∈ [-255, 255]` (paper Section V-E). In circuit: computed once for all 256 channel values into a lookup table; each channel is one lookup | 3 per original; each edit spends 1 |

Originality is proven as the identity transformation from the signed original to itself.

**Provenance budgets** (paper Section V-G): `Provenance[id]` holds transformation `id`'s remaining budget. It is part of the image hash, so the camera's signature covers it. Each contrast edit must lower the contrast budget by exactly 1, and is impossible at 0. All other slots must stay unchanged.

**Adding a transformation:** write the out-of-circuit `Apply`, an `Fr_*` struct with `GetFlag` and `Check`, add a field to `PhotoGnark`, list it in `transformations()`, and set its flag and parameters in `Assignment`.

### Keys and proving

- `camera.NewCamera()` compiles the circuit once and runs the Groth16 setup. The compiled circuit is stored in `ProverKeys.CCS`.
- `photoproof.Prove` builds the witness and proves. `Photograph.Verify()` needs only the image, the proof and the verifying keys.

## Running

Requires Go 1.24.5 or newer.

```bash
go build ./...
go test ./... -count=1                                       # all tests
go test ./camera -run TestBenchmarkPhotoGnark -v -count=1    # Table II style numbers
go run .                                                     # demo: photo, identity edit, contrast edit
```

Change the image size with `const N` in `image/image.go`.

## Results

Groth16 on BN254, one local machine. PhotoGnark times are medians of 6 runs (N=16), 3 runs (N=32) and 1 run (N=128). PhotoProof [1] figures are from its Table II.

| N | | Constraints | Setup | Prove (contrast edit) | Verify | Proving key | Verifying key | Proof |
|---|---|---|---|---|---|---|---|---|
| 16 | PhotoGnark | 60,674 | 5.0 s | 0.55 s | 4.9 ms | 11.1 MB | 592 B | 196 B |
| 16 | PhotoProof | 171,815 | 16.9 s | 14.0 s | 90 ms | 144.4 MB | 2.7 MB | 2.67 KB |
| 32 | PhotoGnark | 178,449 | 17.4 s | 1.64 s | 9.1 ms | 36.2 MB | 592 B | 196 B |
| 32 | PhotoProof | 706,959 | 32.9 s | 25.2 s | 100 ms | 255.5 MB | 2.7 MB | 2.67 KB |
| 128 | PhotoGnark | 2,514,823 | 313 s | 25.5 s | 83 ms | 505 MB | 592 B | 196 B |
| 128 | PhotoProof | 12,531,999 | 367 s | 306 s | 500 ms | 2,601 MB | 2.7 MB | 2.67 KB |

At N=128: 5× fewer constraints, 12× faster proving, 6× faster verification, a 5× smaller proving key and a 14× smaller proof. Setup (once per camera) is about the same.

PhotoGnark's verify time includes hashing the image. Its verifying key stays 592 B at any N, because the only public inputs are the output hash and the camera key.

These are indicative, not like-for-like:
- PhotoProof's circuit also supports crop, flip, transpose and rotation, and uses recursive proofs (PCD); PhotoGnark currently has identity and contrast, without recursion.
- The machines differ (PhotoProof's prototype ran on 2016 hardware).
- Timings vary between runs on a busy machine (for N=16, prove ranged 0.26–0.57 s).

For large N, raise Go's default 10-minute test timeout:
`go test ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 60m`

## Status and limitations

- **No recursion yet.** Every proof starts from the signed original, so edits cannot be chained, and an editor needs the original image and its signature. Proof-carrying data (recursive proofs) is the next major step; it also makes provenance budgets meaningful across chains.
- **Transformations:** only identity and contrast. Crop, flip, transpose and rotation remain.
- **Security level:** BN254 gives roughly 100-bit security. BLS12-381 would be stronger.
- **Trusted setup:** Groth16 needs a per-circuit setup. PLONK would allow a universal one.

## Version history

| Version | Approach | Lesson carried forward |
|---|---|---|
| V1 | One circuit and key pair per transformation; image JSON-encoded into one field element; proof shipped with its public witness; viewer later recreated the witness | Verifiers must rebuild public inputs themselves. One circuit per transformation reveals which edit was made. |
| V3 | Single circuit; each channel and location hashed as its own field element; `api.Select` between "original" and "edited" cases | Hashing every value separately is sound but costly. `api.Select` does not skip assertions. |
| V4 | Hash and signature examples; in-circuit pixels without locations; pixels packed into one big integer | Locations need not be in the witness. One big integer silently overflows the field. |
| V5 | Single universal circuit, packed and range-checked Poseidon2 hash, in-circuit signature, only the output hash public, flag-sum selection, provenance budgets | |

## Bibliography

[1] A. Naveh and E. Tromer, "PhotoProof: Cryptographic Image Authentication for Any Set of Permissible Transformations," 2016 IEEE Symposium on Security and Privacy (SP), San Jose, CA, USA, 2016, pp. 255-271, doi: 10.1109/SP.2016.23.
