package camera

// End-to-end tests with real Groth16 proofs.
// Run: go test ./camera -run TestEndToEnd -v -count=1

import (
	"testing"

	"github.com/drakstik/PhotoGnark_ACDF/image"
	"github.com/drakstik/PhotoGnark_ACDF/photoproof"
)

func TestEndToEnd(t *testing.T) {
	cam := NewCamera()

	// 1. Original photo verifies
	photo, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal(err)
	}
	if err := photo.Verify(); err != nil {
		t.Fatal("original photo did not verify: ", err)
	}

	editor := photoproof.NewUser()

	// 2. Identity edit verifies
	edited, err := editor.Edit(photo, photoproof.Identity_Tr{}, photoproof.Identity_Tr_Params{})
	if err != nil {
		t.Fatal(err)
	}
	if err := edited.Verify(); err != nil {
		t.Fatal("identity-edited photo did not verify: ", err)
	}

	// 3. Contrast edit verifies, and spends one budget unit
	contrasted, err := editor.Edit(photo, photoproof.Contrast_Tr{}, photoproof.Contrast_Tr_Params{Alpha: 320, Beta: -10})
	if err != nil {
		t.Fatal(err)
	}
	if err := contrasted.Verify(); err != nil {
		t.Fatal("contrast-edited photo did not verify: ", err)
	}
	if got := contrasted.Img.Provenance[image.TrContrast].Tr_Bound; got != image.ContrastBudget-1 {
		t.Fatalf("contrast budget = %d, want %d", got, image.ContrastBudget-1)
	}

	// 4. Changing one pixel of the shown image must fail verification
	tampered := contrasted
	tampered.Img.Pxls[0].RGB[0] ^= 1
	if err := tampered.Verify(); err == nil {
		t.Fatal("tampered image verified")
	}

	// 5. Showing the contrast image with a reset budget must fail verification
	refunded := contrasted
	refunded.Img.Provenance[image.TrContrast].Tr_Bound = image.ContrastBudget
	if err := refunded.Verify(); err == nil {
		t.Fatal("image with refunded budget verified")
	}

	// 6. A different camera key must fail verification
	wrongKey := photo
	wrongKey.VerifyingKeys.Original_PublicKey = photoproof.NewUser().PublicKey
	if err := wrongKey.Verify(); err == nil {
		t.Fatal("proof verified under a different camera key")
	}
}
