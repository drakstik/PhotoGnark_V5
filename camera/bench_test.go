package camera

// Benchmark for PhotoGnark, mirroring the columns of PhotoProof's Table II:
// constraints, generator time, prover time, verifier time, key sizes, proof size.
//
// Place at: camera/bench_test.go
// Run:      go test ./camera -run TestBenchmarkPhotoGnark -v -count=1

import (
	"io"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_ACDF/image"
	"github.com/drakstik/PhotoGnark_ACDF/photoproof"
)

// Serialized size in bytes of a key or proof.
func size(t *testing.T, w io.WriterTo) int64 {
	n, err := w.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBenchmarkPhotoGnark(t *testing.T) {
	field := ecc.BN254.ScalarField()

	// 1. Compile the compliance predicate
	start := time.Now()
	ccs, err := frontend.Compile(field, r1cs.NewBuilder, &photoproof.PhotoGnark{})
	if err != nil {
		t.Fatal("compile: ", err)
	}
	tCompile := time.Since(start)

	// 2. Generator (Groth16 setup)
	start = time.Now()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatal("setup: ", err)
	}
	tSetup := time.Since(start)

	admin := photoproof.NewUser()
	cam := Camera{
		Admin:        admin,
		ProvingKey:   photoproof.ProverKeys{ProvingKey: pk, Original_PublicKey: admin.PublicKey},
		VerifyingKey: photoproof.VerifierKeys{VerifyingKey: vk, Original_PublicKey: admin.PublicKey},
	}

	// 3. Prover (original photo). Note: Prove() recompiles the circuit internally,
	//    so this time includes one extra compile (~tCompile).
	start = time.Now()
	photo, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal("prove: ", err)
	}
	tProve := time.Since(start)

	// 4. Verifier: rebuild the public witness the same way ProveOriginal() does
	var sig eddsa.Signature
	sig.Assign(1, photo.Proof.Signature)
	z := photo.Z.ToFr()
	assignment := photoproof.PhotoGnark{
		Z_in:          z,
		Z_out:         z,
		PublicKey_out: z.Original_PublicKey,
		Signature_out: sig,
		Originality:   1,
		Parameters:    photoproof.Fr_Identity_Tr_Params{},
		Identity:      photoproof.Fr_Identity_Tr{Flag: 1},
	}
	pub, err := frontend.NewWitness(&assignment, field, frontend.PublicOnly())
	if err != nil {
		t.Fatal("public witness: ", err)
	}

	start = time.Now()
	if err := groth16.Verify(photo.Proof.PCD_Proof, vk, pub); err != nil {
		t.Fatal("verify: ", err)
	}
	tVerify := time.Since(start)

	t.Logf("N=%d  constraints=%d  public=%d  secret=%d",
		image.N, ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables())
	t.Logf("compile=%v  setup=%v  prove=%v (incl. recompile)  verify=%v",
		tCompile, tSetup, tProve, tVerify)
	t.Logf("pk=%.2f MB  vk=%d B  proof=%d B",
		float64(size(t, pk))/1e6, size(t, vk), size(t, photo.Proof.PCD_Proof))
}
