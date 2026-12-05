package camera

import (
	"fmt"

	"github.com/drakstik/PhotoGnark_ACDF/image"
	"github.com/drakstik/PhotoGnark_ACDF/photoproof"
)

// Returns a new photograph and proves originality.
func (cam *Camera) TakePhotograph(flag string) (photoproof.Photograph, error) {
	fmt.Println("********[Camera] Taking photograph********")
	img, err := image.NewImage(flag) // "black", "white" or "random"
	if err != nil {
		fmt.Println("Error while running NewImage(): " + err.Error())
		return photoproof.Photograph{}, err
	}

	original_signature, err := cam.Admin.Sign(img) // Sign ImageHash(img) as the camera Admin
	if err != nil {
		fmt.Println("[TakePhotograph()] Error while signing a new image")
		return photoproof.Photograph{}, err
	}

	// Proof of originality = identity transformation from the signed original to itself
	proof, err := photoproof.Prove(cam.ProvingKey, img, original_signature, img, photoproof.Identity_Tr{}, photoproof.Identity_Tr_Params{})
	if err != nil {
		fmt.Println("[TakePhotograph()] Error while proving a new image")
		return photoproof.Photograph{}, err
	}
	fmt.Println("********Proving Originality was successful...********")

	photo := photoproof.Photograph{
		Img:                img,
		PCD_Proof:          proof,
		VerifyingKeys:      cam.VerifyingKey,
		ProvingKeys:        cam.ProvingKey,
		Original:           img,
		Original_Signature: original_signature,
	}

	cam.Photographs = append(cam.Photographs, photo) // Add photo to list of photos in camera

	return photo, nil
}
