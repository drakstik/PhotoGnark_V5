package photoproof

import (
	"fmt"
)

// Input: Photograph, transformation, parameters
// Output: edited Photograph with a proof that it was produced by a permissible transformation
func (user User) Edit(photo_in Photograph, tr Transformation, params Parameters) (Photograph, error) {
	fmt.Println("********Editor: " + tr.GetName() + "********")

	// Single-hop (until recursion): transformations are applied to the signed original.
	img_out, err := tr.Apply(photo_in.Original, params)
	if err != nil {
		fmt.Println("[Edit] Applying transformation failed\n" + err.Error())
		return Photograph{}, err
	}

	proof, err := ProveImage(photo_in.ProvingKeys, photo_in.Original, photo_in.Original_Signature, img_out, tr, params)
	if err != nil {
		fmt.Println("[Edit] Proving image failed\n" + err.Error())
		return Photograph{}, err
	}

	return Photograph{
		Img:                img_out,
		Proof:              &proof,
		VerifyingKeys:      photo_in.VerifyingKeys,
		ProvingKeys:        photo_in.ProvingKeys,
		Original:           photo_in.Original,
		Original_Signature: photo_in.Original_Signature,
	}, nil
}
