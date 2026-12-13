package camera

import (
	"fmt"

	"github.com/drakstik/PhotoGnark_V5/image"
	"github.com/drakstik/PhotoGnark_V5/photoproof"
)

// Returns a new photograph and proves originality.
// flag: "black", "white" or "random"
func (cam *Camera) TakePhotograph(flag string) (photoproof.Photograph, error) {
	fmt.Println("********[Camera] Taking photograph********")
	img, err := image.NewImage(flag)
	if err != nil {
		fmt.Println("Error while running NewImage(): " + err.Error())
		return photoproof.Photograph{}, err
	}
	return cam.Capture(img)
}

// Signs an image as this camera and proves originality.
func (cam *Camera) Capture(img image.Image) (photoproof.Photograph, error) {
	original_signature, err := cam.Admin.Sign(img) // Sign the image's Merkle root as the camera Admin
	if err != nil {
		fmt.Println("[Capture()] Error while signing a new image")
		return photoproof.Photograph{}, err
	}

	// Proof of originality = identity transformation from the signed original to itself
	proof, err := photoproof.ProveImage(cam.ProvingKey, img, original_signature, img,
		photoproof.Identity_Tr{}, photoproof.Identity_Tr_Params{})
	if err != nil {
		fmt.Println("[Capture()] Error while proving a new image: " + err.Error())
		return photoproof.Photograph{}, err
	}
	fmt.Println("********Proving Originality was successful...********")

	photo := photoproof.Photograph{
		Img:                img,
		Proof:              proof,
		VerifyingKeys:      cam.VerifyingKey,
		ProvingKeys:        cam.ProvingKey,
		Original:           img,
		Original_Signature: original_signature,
	}

	cam.Photographs = append(cam.Photographs, photo) // Add photo to list of photos in camera

	return photo, nil
}
