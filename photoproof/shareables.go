package photoproof

import (
	"github.com/consensys/gnark-crypto/signature"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/drakstik/PhotoGnark_V5/image"
)

// Prover keys from the Admin
type ProverKeys struct {
	CCS                constraint.ConstraintSystem // compiled tile circuit, made once by the Generator
	ProvingKey         groth16.ProvingKey
	Original_PublicKey signature.PublicKey
}

// Verifier keys from the Admin
type VerifierKeys struct {
	VerifyingKey       groth16.VerifyingKey
	Original_PublicKey signature.PublicKey
}

// A photograph passed from node to node.
type Photograph struct {
	/* Shared with viewers: enough to verify */
	Img           image.Image // the image being shown
	VerifyingKeys VerifierKeys

	// Exactly one of these two is set.
	//
	// An untouched original carries the camera's signature. There is nothing to hide,
	// so no zero-knowledge proof is needed: signing and checking take milliseconds.
	// An edited photo carries one proof per tile, which hides the original.
	//
	// To show an original WITHOUT revealing which signed photo it is, apply the
	// identity edit: its proofs can't be linked to the camera's signature.
	CameraSignature []byte
	Proof           *ImageProof

	/* Prover-only: needed to create a new proof, never needed to verify.
	   Until recursion is added, every proof starts from the signed original,
	   so an editor needs the original image and its camera signature.
	   With recursion, these fields go away and the previous proof is used instead. */
	ProvingKeys        ProverKeys
	Original           image.Image
	Original_Signature []byte
}
