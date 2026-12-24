package camera

import (
	"fmt"

	"github.com/drakstik/PhotoGnark_V5/image"
	"github.com/drakstik/PhotoGnark_V5/photoproof"
)

// Returns a new photograph, signed by the camera.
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

// Signs an image as this camera. No proof is made: an untouched original is checked
// by its signature (see photoproof.Photograph).
func (cam *Camera) Capture(img image.Image) (photoproof.Photograph, error) {
	original_signature, err := cam.Admin.Sign(img) // Sign the image's Merkle root as the camera Admin
	if err != nil {
		fmt.Println("[Capture()] Error while signing a new image")
		return photoproof.Photograph{}, err
	}

	photo := photoproof.Photograph{
		Img:                img,
		CameraSignature:    original_signature,
		VerifyingKeys:      cam.VerifyingKey,
		ProvingKeys:        cam.ProvingKey,
		Original:           img,
		Original_Signature: original_signature,
	}

	cam.Photographs = append(cam.Photographs, photo) // Add photo to list of photos in camera

	return photo, nil
}
