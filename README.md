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
- **Packing:** 10 pixels (24 bits each, 240 bits total) fit in one BN254 scalar field element. Provenance values get one element each.
- **Hash:** MiMC over the packed elements, computed the same way in circuit (`Fr_ImageHash`) and out of circuit (`ImageHash`).
- **Range checks:** every channel is checked to be in `[0, 255]` inside the circuit. Without this, `(G, B)` and `(G-1, B+256)` would pack to the same value.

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
| Contrast/brightness | `y = clamp(floor(Alpha·x/256) + β, 0, 255)`, `α = Alpha/256 ∈ [0, 256)`, `β ∈ [-255, 255]` (paper Section V-E) | 3 per original; each edit spends 1 |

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

Groth16 on BN254, local machine:

| | PhotoGnark, N=5 | PhotoProof [1], N=16 |
|---|---|---|
| Constraints | 25,456 | 171,815 |
| Setup | 0.75 s | 16.9 s |
| Prove | ~0.1 s | 14.0 s |
| Verify | ~1.7 ms (incl. image hash) | — |
| Proving key | 4.4 MB | 144 MB |
| Verifying key | 592 B | — |
| Proof | 196 B | ~2.7 KB |

PhotoProof's numbers include more transformations (crop, flip, transpose, rotation), so the comparison is indicative only.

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
| V5 | Single universal circuit, packed and range-checked MiMC hash, in-circuit signature, only the output hash public, flag-sum selection, provenance budgets | |

## Bibliography

[1] A. Naveh and E. Tromer, "PhotoProof: Cryptographic Image Authentication for Any Set of Permissible Transformations," 2016 IEEE Symposium on Security and Privacy (SP), San Jose, CA, USA, 2016, pp. 255-271, doi: 10.1109/SP.2016.23.
