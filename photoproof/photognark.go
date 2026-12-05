package photoproof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

/*
PhotoGnark compliance predicate (single-hop, before recursion).

Statement proven:

	"I know an image Img_in signed by the camera (AdminPK), and an image Img_out
	 with ImageHash(Img_out) = Digest_out, such that Img_out is the result of
	 exactly one permissible transformation applied to Img_in."

Public inputs (what the verifier supplies):
  - Digest_out: ImageHash of the image the verifier is looking at.
    The verifier computes it itself, outside the circuit.
  - AdminPK:    the camera's public key (part of the verifying keys).

Everything else is secret: both images' pixels, the camera signature,
and which transformation was applied.

Each image is hashed exactly once.
*/
type PhotoGnark struct {
	// Public
	Digest_out frontend.Variable `gnark:",public"`
	AdminPK    eddsa.PublicKey   `gnark:",public"`

	// Secret
	Img_in  image.Fr_Image  `gnark:",secret"`
	Img_out image.Fr_Image  `gnark:",secret"`
	Sig_in  eddsa.Signature `gnark:",secret"` // camera signature over ImageHash(Img_in)

	/* Permissible transformations. Exactly one must have Flag = 1. */
	Identity Fr_Identity_Tr `gnark:",secret"`
	Contrast Fr_Contrast_Tr `gnark:",secret"`
}

func (circuit *PhotoGnark) Define(api frontend.API) error {
	// 1. Hash each image once
	hIn := image.Fr_ImageHash(api, circuit.Img_in)
	hOut := image.Fr_ImageHash(api, circuit.Img_out)

	// 2. The output image is the one the verifier is looking at
	api.AssertIsEqual(hOut, circuit.Digest_out)

	// 3. The input image was signed by the camera
	Verify_Signature(api, hIn, circuit.Sig_in, circuit.AdminPK)

	// 4. Img_in -> Img_out is exactly one permissible transformation
	Check_Transformation(api, circuit, hIn, hOut)

	return nil
}

// List of all permissible transformations in the circuit.
// Add new transformations here (and as fields of PhotoGnark).
func (circuit *PhotoGnark) transformations() []Fr_Transformation {
	return []Fr_Transformation{
		circuit.Identity,
		circuit.Contrast,
	}
}

// Asserts that exactly one transformation is selected, and that it holds.
//
// Each Check() returns 0/1 and must NOT assert, because every Check() runs
// for every proof (circuits have no if/else). Only the selected
// transformation's result counts:
//
//	sum(flag_i)          == 1   exactly one transformation selected
//	sum(flag_i * ok_i)   == 1   and it holds
func Check_Transformation(api frontend.API, circuit *PhotoGnark, hIn, hOut frontend.Variable) {
	var nbFlags frontend.Variable = 0
	var nbOk frontend.Variable = 0

	for _, tr := range circuit.transformations() {
		flag := tr.GetFlag()
		api.AssertIsBoolean(flag)

		ok := tr.Check(api, &circuit.Img_in, &circuit.Img_out, hIn, hOut)

		nbFlags = api.Add(nbFlags, flag)
		nbOk = api.Add(nbOk, api.Mul(flag, ok))
	}

	api.AssertIsEqual(nbFlags, 1)
	api.AssertIsEqual(nbOk, 1)
}
