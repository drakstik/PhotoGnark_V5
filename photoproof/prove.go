package photoproof

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

// Builds the full circuit assignment (public + secret) for:
// original --tr(params)--> img_out
func Assignment(original image.Image, original_sig []byte, admin_pk_bytes []byte,
	img_out image.Image, tr Transformation, params Parameters) (PhotoGnark, error) {

	var sig eddsa.Signature
	sig.Assign(1, original_sig)

	var pk eddsa.PublicKey
	pk.Assign(1, admin_pk_bytes)

	// Unselected transformations get flag 0 and harmless parameters
	// (every Check runs, so its helper values must still be valid).
	circuit := PhotoGnark{
		Digest_out: image.ImageHash(img_out),
		AdminPK:    pk,
		Img_in:     image.ImageToFr(original),
		Img_out:    image.ImageToFr(img_out),
		Sig_in:     sig,
		Identity:   Fr_Identity_Tr{Flag: 0},
		Contrast:   Fr_Contrast_Tr{Flag: 0, Alpha: AlphaOne, BetaShift: BetaMax}, // α = 1, β = 0
	}

	// Set the flag (and parameters) of the applied transformation
	switch tr.GetName() {
	case "identity":
		circuit.Identity.Flag = 1

	case "contrast":
		p, ok := params.(Contrast_Tr_Params)
		if !ok {
			return PhotoGnark{}, errors.New("contrast: wrong parameter type")
		}
		if err := p.Validate(); err != nil {
			return PhotoGnark{}, err
		}
		circuit.Contrast = Fr_Contrast_Tr{
			Flag:      1,
			Alpha:     p.Alpha,
			BetaShift: int(p.Beta) + BetaMax,
		}

	default:
		return PhotoGnark{}, errors.New("unknown transformation: " + tr.GetName())
	}

	return circuit, nil
}

// Proves that img_out = tr(original, params), where original is signed by the camera.
// Uses the circuit compiled once by the Generator (pk.CCS).
func Prove(pk ProverKeys, original image.Image, original_sig []byte,
	img_out image.Image, tr Transformation, params Parameters) (groth16.Proof, error) {

	if pk.CCS == nil {
		return nil, errors.New("prover keys have no compiled circuit (CCS)")
	}

	assignment, err := Assignment(original, original_sig, pk.Original_PublicKey.Bytes(), img_out, tr, params)
	if err != nil {
		return nil, err
	}

	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		return nil, err
	}

	return groth16.Prove(pk.CCS, pk.ProvingKey, witness)
}
