//go:build icicle

package photoproof

import (
	"bytes"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	icicle_groth16 "github.com/consensys/gnark/backend/accelerated/icicle/groth16"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
)

// Prover backend of this build (NVIDIA GPU through ICICLE, CUDA only).
const ProverBackend = "icicle (GPU)"

// ICICLE needs its own proving-key type. Each native key is converted once,
// through the shared binary format, and reused for every tile.
var gpuKeys sync.Map // groth16.ProvingKey -> ICICLE groth16.ProvingKey

func gpuKey(pk groth16.ProvingKey) (groth16.ProvingKey, error) {
	if k, ok := gpuKeys.Load(pk); ok {
		return k.(groth16.ProvingKey), nil
	}
	var buf bytes.Buffer
	if _, err := pk.WriteTo(&buf); err != nil {
		return nil, err
	}
	k := icicle_groth16.NewProvingKey(ecc.BN254)
	if _, err := k.ReadFrom(&buf); err != nil {
		return nil, err
	}
	actual, _ := gpuKeys.LoadOrStore(pk, k)
	return actual.(groth16.ProvingKey), nil
}

// Proves one tile on the GPU. The proof is a standard Groth16 proof:
// it verifies with the normal (CPU) verifier.
func proveTile(ccs constraint.ConstraintSystem, pk groth16.ProvingKey, w witness.Witness) (groth16.Proof, error) {
	k, err := gpuKey(pk)
	if err != nil {
		return nil, err
	}
	return icicle_groth16.Prove(ccs, k, w)
}
