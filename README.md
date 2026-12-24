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

An image is split into tiles (for a 1080 px photo: 9×9 tiles of 128×128 pixels, 1152×1152 with padding). The camera signs one Merkle root over all tile hashes plus the provenance hash. An edit produces one proof per tile, all sharing a value `Link`. Tile proof *i* states:

> "I know an image signed by the camera whose tile *i*, under one permissible transformation, becomes the tile with hash `Digest_out`, and whose provenance becomes the provenance with hash `ProvDigest_out`. `Link` = H(signed root, random salt, transformation, parameters)."

| Value | Visibility | Notes |
|---|---|---|
| `TileIndex` | public | Which tile the proof is for |
| `Digest_out` = hash of output tile | public | The verifier computes it from the image it is shown |
| `ProvDigest_out` = hash of output provenance | public | Likewise |
| `Link` | public | Must be identical for every tile of the image |
| `AdminPK` (camera public key) | public | Part of the verifying keys |
| Input and output pixels | secret | |
| Signed Merkle root, its signature, Merkle paths | secret | Checked inside the circuit |
| Salt, transformation, its parameters | secret | Bound into `Link` |

Because the signature is checked inside the circuit and the root is only revealed inside a salted hash, nothing identifies the original. This restores the zero-knowledge property the paper had to relax (its Section V-F). Requiring one `Link` across all tiles stops splicing: tiles from different photos, or from different edits of one photo, cannot be combined.

## Design

### Images and hashing (`image/`)

- An image is `TX×TY` tiles of `N×N` pixels of `[R, G, B]` bytes, plus `P` provenance slots for the whole image. `LoadImage` reads a PNG or JPEG and pads it with black.
- A pixel's location is its index in its tile (`i = y*N + x`). It is fixed when the circuit is compiled and is not part of the witness.
- **Packing:** 10 pixels (24 bits each, 240 bits total) fit in one BN254 scalar field element. All 10 provenance slots (8-bit name, 16-bit budget) fit in one more element.
- **Hash:** Poseidon2, computed the same way in circuit and out of circuit. Tiles use a wide sponge (16 state elements, 15 absorbed at a time), which costs about 5× fewer constraints per pixel than the narrow, 2-element hash used for everything else. Gnark ships the BN254 parameters for both. Tile and provenance hashes start from different tags, so neither can pass for the other or for a Merkle node.
- **Merkle tree:** tile hashes, then the provenance hash, padded with zeros to 1024 leaves (depth 10, up to 1023 tiles; a 12-megapixel photo needs 768). The camera signs the root.
- **8-bit channels:** without a check, `(G, B)` and `(G-1, B+256)` would pack to the same value. Provenance fields are range-checked in circuit. Tile channels are not: each transformation must guarantee them, on both sides. Contrast does it for free: its 256-entry lookup table only accepts 8-bit inputs, and the packed output must equal packed table entries, which are clamped to 0..255. Identity compares the output hash with the signed input hash. The output tile enters the circuit already packed. See the soundness rule on `Fr_Transformation`.

### Circuit (`photoproof/photognark.go`), one per tile

1. Hash the input and output tile and the input and output provenance (once each).
2. Output hashes equal `Digest_out` and `ProvDigest_out`.
3. The input tile is leaf `TileIndex`, and the input provenance is the provenance leaf, of the same Merkle root.
4. EdDSA-verify the camera signature on that root.
5. `Link` = H(tag, root, salt, every transformation's flag and parameters).
6. Exactly one transformation flag is set, and that transformation's `Check` returns 1:
   `sum(flag) == 1` and `sum(flag * ok) == 1`.

Every `Check` runs for every proof (circuits have no `if`). A `Check` may *assert* only facts an honest prover can always satisfy, such as parameter ranges. Whether the output matches the input is *returned* as 0/1.

### Transformations

| Name | Rule | Budget |
|---|---|---|
| Identity | output = input (equal hashes) | none |
| Contrast/brightness | `y = clamp(floor(Alpha·x/256) + β, 0, 255)`, `α = Alpha/256 ∈ [0, 256)`, `β ∈ [-255, 255]` (paper Section V-E). In circuit: computed once for all 256 channel values into a lookup table; each channel is one lookup | 3 per original; each edit spends 1 |

An untouched original needs no proof: the camera's signature is enough, and takes milliseconds. To show an original without revealing *which* signed photo it is, apply the identity edit.

**Provenance budgets** (paper Section V-G): `Provenance[id]` holds transformation `id`'s remaining budget. It is part of the image hash, so the camera's signature covers it. Each contrast edit must lower the contrast budget by exactly 1, and is impossible at 0. All other slots must stay unchanged.

**Adding a transformation:** write the out-of-circuit `Apply` (whole image), an `Fr_*` struct with `GetFlag`, `LinkParams` and `Check` (one tile), add a field to `PhotoGnark`, list it in `transformations()`, and set its flag and parameters in `Assignments`. Transformations that move pixels between tiles (rotation, resizing, arbitrary crops) need more design.

### Keys and proving

- `camera.NewCamera()` compiles the tile circuit once and runs the Groth16 setup. The compiled circuit is stored in `ProverKeys.CCS`.
- `photoproof.ProveImage` proves all tiles; `ProveWorkers` sets how many tile proofs run at once. `Photograph.Verify()` checks all tiles in parallel and needs only the image, the proofs and the verifying keys.

## Running

Requires Go 1.24.5 or newer.

```bash
go build ./...
go test ./... -count=1        # all tests (small development image: 2x2 tiles of 16x16)
go run .                      # demo: photo, identity edit, contrast edit
scripts/bench.sh              # all tests, then a timed 1080 px photo
```

The image size is a build tag (`image/size_*.go`): none for the small test image, `-tags=photo1080`, `-tags=photo12mp`, or `-tags=gpu64` (1080 px as 64 px tiles). `scripts/bench.sh -h` lists its options; `ProveWorkers` (`PHOTOGNARK_WORKERS` in the benchmark) is the number of tiles proven at once.

**GPU proving** (NVIDIA/CUDA only): build with `-tags=icicle`. **Experimental: it can crash at random with ICICLE v3.2.2, and was slower than a desktop CPU.** See [docs/GPU.md](docs/GPU.md) for setting up a rented GPU machine.

## Results

### Current circuit (wide hash), 1152×1152 photo, 81 tiles of 128 px

Same desktop as below (Ryzen 7 3700X, CPU only), contrast edit, December 2026. 247,850 constraints per tile, 61 MB proving key, 15 s setup.

| Tiles at once | Before | Now | Speedup | Peak memory now |
|---|---|---|---|---|
| 1 | 4 min 12 s | 1 min 24 s | 3.0× | 1.1 GB |
| 2 | 3 min 22 s | **1 min 2 s** | 3.3× | 1.4 GB |
| 3 | 3 min 16 s | 59 s | 3.3× | 1.7 GB |
| 4 | | 58 s | | 2.0 GB |

Verifying the whole photo takes 0.24 s (before: 0.51 s). An untouched original is signed in 0.12 s and checked in 0.08 s, without a proof. Beyond 2 tiles at once the CPU is saturated.

The tables below were measured **before** the wide hash.

Groth16 on BN254. PhotoGnark measured on one desktop (AMD Ryzen 7 3700X, 8 cores / 16 threads, 32 GB RAM, CPU only). PhotoProof [1] figures are from its Table II (2016 hardware).

### 128×128 pixels: one PhotoGnark tile vs PhotoProof's largest image

| | PhotoGnark tile | PhotoProof N=128 |
|---|---|---|
| Constraints | 831,181 | 12,531,999 |
| Setup (once per camera) | 42 s | 367 s |
| Prove | 3.1 s | 306 s |
| Verify | 6.3 ms (81 tiles verified in parallel: 0.51 s) | 500 ms |
| Proving key | 185 MB | 2,601 MB |
| Verifying key | 688 B | 2.7 MB |
| Proof | 196 B | 2.67 KB |

### 1152×1152 image (1080 px target, 81 tiles)

| | 1 worker | 2 workers | 3 workers |
|---|---|---|---|
| Prove (contrast edit, all tiles) | 4 min 12 s | 3 min 22 s | 3 min 16 s |
| Verify (all tiles, in parallel, incl. hashing) | | | 0.51 s |
| Proofs, total | 15.9 KB | 15.9 KB | 15.9 KB |

Workers are tile proofs run at once. Beyond 2, the 8-core CPU is saturated. Memory stays around the size of one tile proof per worker, so a whole photo proves on an ordinary desktop.

### GPU (NVIDIA A40, rented), old circuit

8 tiles of 64×64 on one Runpod machine (NVIDIA A40, 9 vCPUs), CPU and GPU builds of the same code:

| | 1 worker | 2 workers |
|---|---|---|
| CPU | 1.59 s per tile | 1.23 s per tile |
| GPU (ICICLE) | **0.62 s per tile** | 0.63 s per tile |

The GPU is about 2× faster than that machine's CPU. Witness solving and hashing stay on the CPU, which limits the gain, and a second worker adds nothing. A 1080 px photo as 324 tiles of 64 px would take about 3.4 minutes on the A40, similar to the desktop CPU with 128 px tiles.

With the current circuit, one full 1080 px run with 128 px tiles took 1 min 12 s on the A40, slower than the desktop CPU (1 min 2 s), and the next run crashed inside ICICLE v3.2.2 ("illegal memory access"). See [docs/GPU.md](docs/GPU.md).

### How the 128×128 circuit got smaller

| Step | Constraints | Prove |
|---|---|---|
| Pixels bound to the hash, single image (laptop) | 2,514,823 | 25.5 s |
| Packed provenance, contrast lookup table, packed comparisons (PC) | 1,396,286 | 8.4 s |
| Poseidon2 instead of MiMC, newer Gnark (PC) | 923,229 | 3.1 s |
| Tiles: no input range checks, plus Merkle paths and Link (PC) | 831,181 | 3.1 s |
| Wide sponge for tiles, packed output without range checks | 247,850 | 1.0 s |

These are indicative, not like-for-like:
- PhotoProof's circuit also supports crop, flip, transpose and rotation, and uses recursive proofs (PCD); PhotoGnark currently has identity and contrast, without recursion.
- The machines differ.

## Status and limitations

- **No recursion yet.** Every proof starts from the signed original, so edits cannot be chained, and an editor needs the original image and its signature. Proof-carrying data (recursive proofs) is the next major step; it also makes provenance budgets meaningful across chains.
- **Proving time:** a whole 1080 px photo takes about one minute on one desktop CPU. Tiles are independent, so more machines divide that time. The GPU backend (ICICLE v3.2.2, NVIDIA only) is neither faster than that nor reliable yet.
- **Transformations:** only identity and contrast. Crop, flip, transpose and rotation remain.
- **Security level:** BN254 gives roughly 100-bit security. BLS12-381 would be stronger.
- **Trusted setup:** Groth16 needs a per-circuit setup. PLONK would allow a universal one.

## Version history

| Version | Approach | Lesson carried forward |
|---|---|---|
| V1 | One circuit and key pair per transformation; image JSON-encoded into one field element; proof shipped with its public witness; viewer later recreated the witness | Verifiers must rebuild public inputs themselves. One circuit per transformation reveals which edit was made. |
| V3 | Single circuit; each channel and location hashed as its own field element; `api.Select` between "original" and "edited" cases | Hashing every value separately is sound but costly. `api.Select` does not skip assertions. |
| V4 | Hash and signature examples; in-circuit pixels without locations; pixels packed into one big integer | Locations need not be in the witness. One big integer silently overflows the field. |
| V5 | Universal tile circuit, packed and range-checked Poseidon2 hash, Merkle-root signing checked in circuit, only output hashes and a salted Link public, flag-sum selection, provenance budgets | Proving cost is set by tile size, not image size. |

## Bibliography

[1] A. Naveh and E. Tromer, "PhotoProof: Cryptographic Image Authentication for Any Set of Permissible Transformations," 2016 IEEE Symposium on Security and Privacy (SP), San Jose, CA, USA, 2016, pp. 255-271, doi: 10.1109/SP.2016.23.
