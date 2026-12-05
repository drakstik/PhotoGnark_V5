package photoproof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

// Parameters of a transformation (e.g. contrast's alpha and beta).
type Parameters interface {
	GetName() string
}

// Out-of-circuit transformation: what an editor runs.
type Transformation interface {
	GetName() string
	// Returns the transformed image, including its updated provenance.
	Apply(img image.Image, params Parameters) (image.Image, error)
}

/*--------------------------------------Gnark-Friendly Transformations---------------------------------*/

// In-circuit transformation: what the circuit checks.
type Fr_Transformation interface {
	// 1 if this transformation is the one applied, else 0
	GetFlag() frontend.Variable

	// Returns 1 if out is a valid result of this transformation on in, else 0.
	//
	// Check runs for every proof, even when its flag is 0. So it may only
	// ASSERT things an honest prover can always satisfy whatever the images are
	// (e.g. range checks on its own parameters and helper values).
	// Whether out matches in must be RETURNED as 0/1, never asserted.
	//
	// hIn and hOut are the already-computed ImageHash of in and out.
	Check(api frontend.API, in, out *image.Fr_Image, hIn, hOut frontend.Variable) frontend.Variable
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
