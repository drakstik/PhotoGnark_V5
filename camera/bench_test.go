package camera

// Benchmark: per-tile circuit (like PhotoProof's Table II) and whole-image totals.
//
// Run a 1080 px photo:
//        go test -tags=photo1080 ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 120m
// PHOTOGNARK_WORKERS=1,2,3 tries several numbers of tiles proven at once, with one setup
// (default 1). scripts/bench.sh does all this and keeps a log.

import (
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/drakstik/PhotoGnark_V5/image"
	"github.com/drakstik/PhotoGnark_V5/photoproof"
)

func size(t *testing.T, w io.WriterTo) int64 {
	n, err := w.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Highest resident memory since the last resetPeak (Linux only; 0 elsewhere).
func peakMB() float64 {
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "VmHWM:" {
			kb, _ := strconv.ParseFloat(f[1], 64)
			return kb / 1000
		}
	}
	return 0
}

func resetPeak() {
	debug.FreeOSMemory()
	_ = os.WriteFile("/proc/self/clear_refs", []byte("5"), 0)
}

func TestBenchmarkPhotoGnark(t *testing.T) {
	var workers []int
	for _, s := range strings.Split(os.Getenv("PHOTOGNARK_WORKERS"), ",") {
		if w, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && w > 0 {
			workers = append(workers, w)
		}
	}
	if len(workers) == 0 {
		workers = []int{1}
	}
	field := ecc.BN254.ScalarField()

	start := time.Now()
	ccs, err := frontend.Compile(field, r1cs.NewBuilder, &photoproof.PhotoGnark{})
	if err != nil {
		t.Fatal("compile: ", err)
	}
	tCompile := time.Since(start)

	start = time.Now()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatal("setup: ", err)
	}
	tSetup := time.Since(start)

	t.Logf("image %dx%d = %d tiles of %dx%d  backend=%s  cpus=%d", image.W, image.H, image.K, image.N, image.N, photoproof.ProverBackend, runtime.NumCPU())
	t.Logf("per tile: constraints=%d  public=%d  secret=%d  pk=%.2f MB  vk=%d B",
		ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables(), float64(size(t, pk))/1e6, size(t, vk))
	t.Logf("once:  compile=%v  setup=%v", tCompile, tSetup)

	admin := photoproof.NewUser()
	cam := Camera{
		Admin:        admin,
		ProvingKey:   photoproof.ProverKeys{CCS: ccs, ProvingKey: pk, Original_PublicKey: admin.PublicKey},
		VerifyingKey: photoproof.VerifierKeys{VerifyingKey: vk, Original_PublicKey: admin.PublicKey},
	}

	// An original is signed, not proven
	start = time.Now()
	photo, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal("capture: ", err)
	}
	tCapture := time.Since(start)
	start = time.Now()
	if err := photo.Verify(); err != nil {
		t.Fatal("verify original: ", err)
	}
	t.Logf("original: capture and sign=%v  verify=%v", tCapture, time.Since(start))

	// Witness solving of one tile alone. It runs on the CPU in every backend,
	// so it is the part of a proof a GPU cannot speed up.
	ctP := photoproof.Contrast_Tr_Params{Alpha: 320, Beta: -10}
	out, err := photoproof.Contrast_Tr{}.Apply(photo.Original, ctP)
	if err != nil {
		t.Fatal(err)
	}
	var salt fr.Element
	if _, err := salt.SetRandom(); err != nil {
		t.Fatal(err)
	}
	edit, err := photoproof.NewEditWitness(&photo.Original, photo.Original_Signature, admin.PublicKey.Bytes(), &out, photoproof.Contrast_Tr{}, ctP, salt)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(edit.Tile(0), field)
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if _, err := ccs.Solve(witness); err != nil {
		t.Fatal("solve: ", err)
	}
	t.Logf("per tile: solve=%v (CPU in every backend; the rest of a proof is curve math a GPU can take)", time.Since(start))

	// Warm-up: the GPU backend converts and uploads the proving key on first use.
	if _, err := photoproof.ProveTile(ccs, pk, witness); err != nil {
		t.Fatal("prove: ", err)
	}

	// A contrast edit of the whole photo, for each number of workers
	for _, w := range workers {
		photoproof.ProveWorkers = w
		resetPeak()
		start = time.Now()
		edited, err := photoproof.NewUser().Edit(photo, photoproof.Contrast_Tr{}, ctP)
		if err != nil {
			t.Fatal("prove contrast: ", err)
		}
		tProve := time.Since(start)
		peak := peakMB()

		start = time.Now()
		if err := edited.Verify(); err != nil {
			t.Fatal("verify: ", err)
		}
		t.Logf("RESULT workers=%d  prove(contrast)=%v  per tile=%v  peak memory=%.0f MB  verify=%v  proofs=%d B",
			w, tProve.Round(time.Millisecond), (tProve / time.Duration(image.K)).Round(time.Millisecond), peak,
			time.Since(start).Round(time.Millisecond), int64(image.K)*size(t, edited.Proof.Tiles[0]))
	}
}
