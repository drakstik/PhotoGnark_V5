package camera

// Benchmark mirroring PhotoProof's Table II:
// constraints, setup, prove, verify times, key sizes, proof size.
//
// Run: go test ./camera -run TestBenchmarkPhotoGnark -v -count=1

import (
	"io"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/drakstik/PhotoGnark_ACDF/image"
	"github.com/drakstik/PhotoGnark_ACDF/photoproof"
)

func size(t *testing.T, w io.WriterTo) int64 {
	n, err := w.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBenchmarkPhotoGnark(t *testing.T) {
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

	// Prove originality (identity)
	start = time.Now()
	photo, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal("prove: ", err)
	}
	tProveId := time.Since(start)

	// Prove a contrast edit
	start = time.Now()
	edited, err := photoproof.NewUser().Edit(photo, photoproof.Contrast_Tr{}, photoproof.Contrast_Tr_Params{Alpha: 320, Beta: -10})
	if err != nil {
		t.Fatal("prove contrast: ", err)
	}
	tProveCt := time.Since(start)

	start = time.Now()
	if err := edited.Verify(); err != nil {
		t.Fatal("verify: ", err)
	}
	tVerify := time.Since(start)

	t.Logf("N=%d  constraints=%d  public=%d  secret=%d",
		image.N, ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables())
	t.Logf("compile=%v  setup=%v  prove(identity)=%v  prove(contrast)=%v  verify=%v (incl. image hash)",
		tCompile, tSetup, tProveId, tProveCt, tVerify)
	t.Logf("pk=%.2f MB  vk=%d B  proof=%d B",
		float64(size(t, pk))/1e6, size(t, vk), size(t, edited.PCD_Proof))
}
