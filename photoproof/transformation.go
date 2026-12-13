package photoproof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/drakstik/PhotoGnark_V5/image"
)

// Parameters of a transformation (e.g. contrast's alpha and beta).
type Parameters interface {
	GetName() string
}

// Out-of-circuit transformation: what an editor runs on a whole image.
type Transformation interface {
	GetName() string
	// Returns the transformed image, including its updated provenance.
	Apply(img image.Image, params Parameters) (image.Image, error)
}

/*--------------------------------------Gnark-Friendly Transformations---------------------------------*/

// What one tile proof sees: the input and output tile, the image's input and
// output provenance, and their already-computed hashes.
type Fr_Step struct {
	TileIn, TileOut *image.Fr_Tile
	ProvIn, ProvOut *[image.P]image.Fr_Provenance
	HIn, HOut       frontend.Variable // tile hashes
	PIn, POut       frontend.Variable // provenance hashes
}

// In-circuit transformation: what each tile proof checks.
type Fr_Transformation interface {
	// 1 if this transformation is the one applied, else 0
	GetFlag() frontend.Variable

	// Parameters bound into the edit's Link, so every tile must use the same ones.
	LinkParams() []frontend.Variable

	// Returns 1 if the step is a valid result of this transformation, else 0.
	//
	// Check runs for every proof, even when its flag is 0. So it may only
	// ASSERT things an honest prover can always satisfy whatever the images are
	// (e.g. range checks on its own parameters and helper values).
	// Whether the output matches the input must be RETURNED as 0/1, never asserted.
	//
	// Input tile channels are NOT range-checked by the circuit: a Check that uses
	// input channel values must constrain them to 8 bits itself (a 256-entry
	// lookup table does this for free). A Check that only compares hashes need not.
	Check(api frontend.API, s Fr_Step) frontend.Variable
}

// Returns 1 if every bit in bits is 1, else 0.
// Sums the bits and compares to the count: one IsZero instead of a long product chain.
func allOnes(api frontend.API, bits []frontend.Variable) frontend.Variable {
	var sum frontend.Variable = 0
	for _, b := range bits {
		sum = api.Add(sum, b)
	}
	return api.IsZero(api.Sub(sum, len(bits)))
}
