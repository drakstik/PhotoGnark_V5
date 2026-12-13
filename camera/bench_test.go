package camera

// Benchmark: per-tile circuit (like PhotoProof's Table II) and whole-image totals.
//
// Run:   go test ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 120m
// Tiles proven at the same time (default 1):
//        PHOTOGNARK_WORKERS=2 go test ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 120m

import (
	"io"
	"os"
	"strconv"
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

func TestBenchmarkPhotoGnark(t *testing.T) {
	if w, err := strconv.Atoi(os.Getenv("PHOTOGNARK_WORKERS")); err == nil && w > 0 {
		photoproof.ProveWorkers = w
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

	admin := photoproof.NewUser()
	cam := Camera{
		Admin:        admin,
		ProvingKey:   photoproof.ProverKeys{CCS: ccs, ProvingKey: pk, Original_PublicKey: admin.PublicKey},
		VerifyingKey: photoproof.VerifierKeys{VerifyingKey: vk, Original_PublicKey: admin.PublicKey},
	}

	// Prove originality (identity), all tiles
	start = time.Now()
	photo, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal("prove: ", err)
	}
	tProveId := time.Since(start)

	// Prove a contrast edit, all tiles
	ctP := photoproof.Contrast_Tr_Params{Alpha: 320, Beta: -10}
	start = time.Now()
	edited, err := photoproof.NewUser().Edit(photo, photoproof.Contrast_Tr{}, ctP)
	if err != nil {
		t.Fatal("prove contrast: ", err)
	}
	tProveCt := time.Since(start)

	start = time.Now()
	if err := edited.Verify(); err != nil {
		t.Fatal("verify: ", err)
	}
	tVerify := time.Since(start)

	// Witness solving of one tile alone. It runs on the CPU in every backend,
	// so it is the part of a proof a GPU cannot speed up.
	var salt fr.Element
	if _, err := salt.SetRandom(); err != nil {
		t.Fatal(err)
	}
	assignments, _, err := photoproof.Assignments(photo.Original, photo.Original_Signature, admin.PublicKey.Bytes(),
		edited.Img, photoproof.Contrast_Tr{}, ctP, salt)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(&assignments[0], field)
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if _, err := ccs.Solve(witness); err != nil {
		t.Fatal("solve: ", err)
	}
	tSolve := time.Since(start)

	k := time.Duration(image.K)
	t.Logf("image %dx%d = %d tiles of %dx%d  workers=%d  backend=%s", image.W, image.H, image.K, image.N, image.N, photoproof.ProveWorkers, photoproof.ProverBackend)
	t.Logf("per tile: constraints=%d  public=%d  secret=%d  pk=%.2f MB  vk=%d B  proof=%d B",
		ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables(),
		float64(size(t, pk))/1e6, size(t, vk), size(t, edited.Proof.Tiles[0]))
	t.Logf("once:  compile=%v  setup=%v", tCompile, tSetup)
	t.Logf("image: prove(identity)=%v  prove(contrast)=%v  verify=%v (incl. hashing)  proofs=%d B",
		tProveId, tProveCt, tVerify, int64(image.K)*size(t, edited.Proof.Tiles[0]))
	t.Logf("per tile (average): prove(contrast)=%v  verify=%v", tProveCt/k, tVerify/k)
	t.Logf("per tile: solve=%v (CPU in every backend; the rest of a proof is curve math a GPU can take)", tSolve)
}
