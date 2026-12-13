package photoproof

// Constraint profile of the PhotoGnark circuit: which functions create the most constraints.
// Run: go test ./photoproof -run TestProfileCircuit -v -count=1
// Details: go tool pprof -top photoproof/circuit.pprof

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/profile"
	"github.com/drakstik/PhotoGnark_V5/image"
)

func TestProfileCircuit(t *testing.T) {
	p := profile.Start(profile.WithPath("circuit.pprof"))
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &PhotoGnark{})
	p.Stop()
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("tile %dx%d  constraints=%d  per pixel=%.1f",
		image.N, image.N, ccs.GetNbConstraints(), float64(ccs.GetNbConstraints())/float64(image.N2))
	t.Logf("Constraints by function:\n%s", p.Top())
}
