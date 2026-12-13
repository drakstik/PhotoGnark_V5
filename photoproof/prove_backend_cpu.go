//go:build !icicle

package photoproof

import (
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
)

// Prover backend of this build. Build with -tags=icicle for the GPU backend.
const ProverBackend = "cpu"

// Proves one tile on the CPU.
func proveTile(ccs constraint.ConstraintSystem, pk groth16.ProvingKey, w witness.Witness) (groth16.Proof, error) {
	return groth16.Prove(ccs, pk, w)
}
