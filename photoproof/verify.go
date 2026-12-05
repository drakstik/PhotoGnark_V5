package photoproof

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

// Verifies that img is authentic, using only public data:
// the image itself, its proof, and the verifying keys.
func Verify(img image.Image, proof groth16.Proof, vk VerifierKeys) error {
	if proof == nil {
		return errors.New("no proof")
	}

	var pk eddsa.PublicKey
	pk.Assign(1, vk.Original_PublicKey.Bytes())

	// Public inputs only. The verifier hashes the image itself.
	public := PhotoGnark{
		Digest_out: image.ImageHash(img),
		AdminPK:    pk,
	}

	publicWitness, err := frontend.NewWitness(&public, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}

	return groth16.Verify(proof, vk.VerifyingKey, publicWitness)
}

// Verifies a Photograph.
func (photo Photograph) Verify() error {
	return Verify(photo.Img, photo.PCD_Proof, photo.VerifyingKeys)
}
