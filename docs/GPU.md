# Proving on an NVIDIA GPU (rented machine)

Gnark accelerates Groth16 proving on NVIDIA GPUs through Ingonyama's ICICLE library (CUDA only; AMD GPUs are not supported). PhotoGnark picks the backend at build time:

- normal build: CPU (`photoproof/prove_backend_cpu.go`)
- `-tags=icicle`: GPU (`photoproof/prove_backend_icicle.go`)

Proofs from both verify with the same verifier.

## Lessons from the first attempt (Runpod, December 2026)

- **The GPU backend is not reliable with ICICLE v3.2.2: use the CPU for real work.** Proofs sometimes crash inside ICICLE's MSM kernel with `an illegal memory access was encountered` (`cuda_msm.cuh:1094` and `:906`, CUDA 13.2), which kills the whole program. Before the wide hash, 128 px tiles crashed on both an RTX PRO 6000 Blackwell and an A40, while 16, 32 and 64 px tiles passed. With the wide hash, 128 px tiles finished one full run on an A40 (243 proofs, all verified) and crashed in the next, with one tile at a time. Because the crash is intermittent, one good run proves little, including for 64 px. The cause is unknown. Worth reporting to Ingonyama/Gnark.
- **A cheap, widely tested card is enough:** an A40 ($0.59/hr on Runpod) worked. Avoid single-GPU listings with fewer than 8 vCPUs: witness solving stays on the CPU.
- **Build all four curves.** Gnark's GPU package links the libraries of every curve it supports (BN254, BLS12-377, BLS12-381, BW6-761), even though PhotoGnark only uses BN254. Building only BN254 fails at link time (`cannot find -licicle_field_bls12_377`).
- **The build takes about 30 minutes** and goes quiet for minutes at "96%" while compiling the large GPU kernels. Run it with `nohup`, so a dropped browser terminal can't kill it.
- **`tail -f` never ends by itself.** When the log's last lines install the `bw6_761` libraries, the build is done; press Ctrl+C.
- **Clone the right branch**, and check that `go.mod` says `github.com/drakstik/PhotoGnark_V5` and that `photoproof/prove_backend_icicle.go` exists.
- **Containers run as root:** drop `sudo`. Each new terminal needs the `export` lines again.
- **Billing runs while you wait.** Stop the pod as soon as the results are copied, and delete it when you are done.

## Results so far

1080 px photo (1152×1152), current circuit, 81 tiles of 128 px, contrast edit:

| Machine | Best time | Per tile | CPU part (solve) per tile |
|---|---|---|---|
| Desktop CPU (Ryzen 7 3700X), 2 tiles at once | **1 min 2 s** | 0.76 s | 0.18 s |
| A40 pod, GPU, 2 tiles at once | 1 min 12 s | 0.89 s | 0.42 s |

The GPU was slower than a desktop CPU. Solving always runs on the CPU and was slow on the pod. The pod reported 96 CPUs; limiting the program to 9 with `taskset -c 0-8` brought solving to 0.33 s, then that run crashed.

Old circuit, 64 px tiles, A40 pod: CPU 1.23 s per tile, GPU 0.62 s.

## 1. Rent a machine

- **GPU:** an A40, RTX A6000 or L40S (Ampere/Ada). One GPU: PhotoGnark uses device 0 only. A tile's proving key is about 60 MB, so GPU memory is not a constraint.
- **CPU and RAM:** at least 8 vCPUs and 32 GB RAM. Parts of each proof (witness solving) stay on the CPU.
- **Template:** one with the CUDA *development* tools (`nvcc`), e.g. a "CUDA … devel, Ubuntu 24.04" image or a PyTorch template.
- **Disk:** about 30 GB. **Time:** about 1.5 hours including the ICICLE build.

Check the GPU and CUDA:

```bash
nvidia-smi
nvcc --version
```

## 2. Install build tools and Go

```bash
apt update && apt install -y build-essential clang cmake git curl
VERSION=$(curl -s 'https://go.dev/VERSION?m=text' | head -1)
curl -LO "https://go.dev/dl/${VERSION}.linux-amd64.tar.gz"
rm -rf /usr/local/go && tar -C /usr/local -xzf "${VERSION}.linux-amd64.tar.gz"
```

## 3. Build and install ICICLE (all curves, in the background)

Use the ICICLE version that matches the `github.com/ingonyama-zk/icicle-gnark/v3` line in PhotoGnark's `go.mod` (v3.2.2 at the time of writing):

```bash
cd ~
git clone https://github.com/ingonyama-zk/icicle-gnark
cd icicle-gnark && git checkout v3.2.2 && cd wrappers/golang
nohup ./build.sh -curve=all > ~/icicle-build.log 2>&1 &
tail -f ~/icicle-build.log          # Ctrl+C stops watching, not the build
```

Meanwhile, do step 4. The build is finished when this lists four files:

```bash
ls /usr/local/lib/libicicle_curve_*.so
```

## 4. Environment and PhotoGnark

```bash
export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
export CGO_LDFLAGS="-L/usr/local/lib -licicle_device -lstdc++ -lm -Wl,-rpath=/usr/local/lib"
export ICICLE_BACKEND_INSTALL_DIR="/usr/local/lib/backend/"

cd ~
git clone -b tiling https://github.com/drakstik/PhotoGnark_V5     # use the branch with the latest work
cd PhotoGnark_V5
head -1 go.mod                                   # github.com/drakstik/PhotoGnark_V5
ls photoproof/prove_backend_icicle.go            # must exist
go get github.com/consensys/gnark/backend/accelerated/icicle/groth16@v0.16.5   # only if go.sum lacks it
go test ./... -count=1                           # CPU build, small image
```

After the ICICLE build has finished:

```bash
go test -tags=icicle ./... -count=1              # GPU build, small image: proofs must verify
```

## 5. Benchmark 1080 px: CPU vs GPU on the same machine

Save each run to a file, so crashes are readable:

```bash
scripts/bench.sh -g -s photo1080 -w 1,2     # GPU, 128 px tiles: may crash
scripts/bench.sh -g -s gpu64 -w 1,2         # GPU, 64 px tiles: no crash seen so far, few runs
scripts/bench.sh -s photo1080 -w 1,2        # CPU of the same machine
```

Run each one several times before trusting it: the crash is intermittent. Retry when ICICLE has a release newer than v3.2.2 that Gnark supports.

Compare the `RESULT` lines. The benchmark proves one tile first, so converting and uploading the proving key is not counted. With 2 workers, one tile's CPU work can overlap another tile's GPU work.

Copy the `bench_test` lines, then stop and delete the pod.
