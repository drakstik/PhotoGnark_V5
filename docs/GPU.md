# Proving on an NVIDIA GPU (rented machine)

Gnark accelerates Groth16 proving on NVIDIA GPUs through Ingonyama's ICICLE library (CUDA only; AMD GPUs are not supported). PhotoGnark picks the backend at build time:

- normal build: CPU (`photoproof/prove_backend_cpu.go`)
- `-tags=icicle`: GPU (`photoproof/prove_backend_icicle.go`)

Proofs from both verify with the same verifier.

## 1. Rent a machine

- **GPU:** any recent NVIDIA data-center or RTX card. A tile's proving key is ~185 MB, so GPU memory is not a constraint.
- **CPU and RAM:** at least 8 vCPUs and 32 GB RAM. Parts of each proof (witness solving) stay on the CPU.
- **Image:** Ubuntu 24.04 with CUDA 13 preinstalled, if offered (the setup Gnark tested). Otherwise install the CUDA toolkit for your GPU.
- **Time:** about 1–2 hours is enough for setup plus a few benchmark runs.

Check the GPU and CUDA:

```bash
nvidia-smi
nvcc --version
```

## 2. Install build tools and Go

```bash
sudo apt update && sudo apt install -y build-essential clang cmake git curl
VERSION=$(curl -s 'https://go.dev/VERSION?m=text' | head -1)
curl -LO "https://go.dev/dl/${VERSION}.linux-amd64.tar.gz"
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "${VERSION}.linux-amd64.tar.gz"
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
source ~/.bashrc
go version
```

## 3. Build and install ICICLE

```bash
git clone https://github.com/ingonyama-zk/icicle-gnark
cd icicle-gnark/wrappers/golang
sudo ./build.sh -curve=all
cd ~
```

This installs the libraries in `/usr/local/lib` and the CUDA backend in `/usr/local/lib/backend`. Then set:

```bash
cat >> ~/.bashrc <<'EOF'
export CGO_LDFLAGS="-L/usr/local/lib -licicle_device -lstdc++ -lm -Wl,-rpath=/usr/local/lib"
export ICICLE_BACKEND_INSTALL_DIR="/usr/local/lib/backend/"
EOF
source ~/.bashrc
```

## 4. Get PhotoGnark

```bash
git clone https://github.com/drakstik/PhotoGnark_V5
cd PhotoGnark_V5
go mod download
go test ./... -count=1                       # CPU build, small image: sanity check
go test -tags=icicle ./... -count=1          # GPU build, small image: proofs must still verify
```

If the GPU build fails to compile or link, paste the error: ICICLE and Gnark versions must match.

## 5. Benchmark 1080 px: CPU vs GPU on the same machine

```bash
sed -i 's/^const N uint64 = .*/const N uint64 = 128/; s/^const TX uint64 = .*/const TX uint64 = 9     \/\/ tiles across/; s/^const TY uint64 = .*/const TY uint64 = 9     \/\/ tiles down/' image/image.go

# CPU, for comparison on this machine
PHOTOGNARK_WORKERS=2 go test ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 120m | grep bench_test

# GPU, 1 and 2 tiles at a time
PHOTOGNARK_WORKERS=1 go test -tags=icicle ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 120m | grep bench_test
PHOTOGNARK_WORKERS=2 go test -tags=icicle ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 120m | grep bench_test
```

Compare `prove(contrast)`: the first GPU proof (`prove(identity)`) also converts and uploads the proving key. With 2 workers, one tile's CPU work can overlap another tile's GPU work.

Watch the GPU while it runs (second terminal):

```bash
watch -n 1 nvidia-smi
```

Copy the `bench_test` lines before you release the machine.
