package camera

// End-to-end tests with real Groth16 proofs, on whole images.
// Run: go test ./camera -run TestEndToEnd -v -count=1

import (
	"testing"

	"github.com/drakstik/PhotoGnark_V5/image"
	"github.com/drakstik/PhotoGnark_V5/photoproof"
)

func TestEndToEnd(t *testing.T) {
	cam := NewCamera()
	editor := photoproof.NewUser()
	ctP := photoproof.Contrast_Tr_Params{Alpha: 320, Beta: -10}

	// 1. Original photo verifies, by its signature alone
	photo, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal(err)
	}
	if err := photo.Verify(); err != nil {
		t.Fatal("original photo did not verify: ", err)
	}

	if photo.Proof != nil {
		t.Fatal("an untouched original should not need a proof")
	}
	alteredOriginal := photo
	alteredOriginal.Img = photo.Img.Clone()
	alteredOriginal.Img.Tiles[image.K-1].Pxls[0].RGB[0] ^= 1
	if err := alteredOriginal.Verify(); err == nil {
		t.Fatal("altered original verified")
	}
	unsigned := photo
	unsigned.CameraSignature = nil
	if err := unsigned.Verify(); err == nil {
		t.Fatal("photo with neither signature nor proof verified")
	}

	// 2. Identity edit verifies, and reveals no signature
	same, err := editor.Edit(photo, photoproof.Identity_Tr{}, photoproof.Identity_Tr_Params{})
	if err != nil {
		t.Fatal(err)
	}
	if err := same.Verify(); err != nil {
		t.Fatal("identity-edited photo did not verify: ", err)
	}

	if same.CameraSignature != nil {
		t.Fatal("an identity edit must not carry the camera's signature")
	}

	// 3. Contrast edit verifies, and spends one budget unit
	contrasted, err := editor.Edit(photo, photoproof.Contrast_Tr{}, ctP)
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
	tampered.Img = contrasted.Img.Clone()
	tampered.Img.Tiles[image.K-1].Pxls[0].RGB[0] ^= 1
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
	for name, p := range map[string]photoproof.Photograph{"signature": photo, "proof": contrasted} {
		p.VerifyingKeys.Original_PublicKey = photoproof.NewUser().PublicKey
		if err := p.Verify(); err == nil {
			t.Fatal(name + " verified under a different camera key")
		}
	}

	// An image with a missing or an extra tile must be refused, not crash
	short := contrasted
	short.Img.Tiles = contrasted.Img.Tiles[:image.K-1]
	long := contrasted
	long.Img.Tiles = append(contrasted.Img.Clone().Tiles, image.Tile{})
	if short.Verify() == nil || long.Verify() == nil {
		t.Fatal("image with the wrong number of tiles verified")
	}

	// None of the attacks above may have changed the honest photos
	if photo.Verify() != nil || contrasted.Verify() != nil {
		t.Fatal("tampering with a copy changed the honest photo")
	}

	if image.K < 2 {
		return
	}

	// 7. Swapping two tiles' proofs must fail verification
	one := uint64(1) // a variable index: a constant 1 would not compile when K == 1
	swapped := copyProof(contrasted)
	swapped.Proof.Tiles[0], swapped.Proof.Tiles[one] = swapped.Proof.Tiles[one], swapped.Proof.Tiles[0]
	if err := swapped.Verify(); err == nil {
		t.Fatal("image with swapped tile proofs verified")
	}

	// 8. Splicing: tile 0 (and its proof) from a different contrast edit of the same
	//    photo. Each tile verifies on its own, but the Links differ.
	brighter, err := editor.Edit(photo, photoproof.Contrast_Tr{}, photoproof.Contrast_Tr_Params{Alpha: 256, Beta: 60})
	if err != nil {
		t.Fatal(err)
	}
	spliced := copyProof(contrasted)
	spliced.Img.Tiles[0] = brighter.Img.Tiles[0]
	spliced.Proof.Tiles[0] = brighter.Proof.Tiles[0]
	if err := spliced.Verify(); err == nil {
		t.Fatal("image spliced from two different edits verified")
	}

	// 9. Splicing a tile from a different camera photo
	otherPhoto, err := cam.TakePhotograph("random")
	if err != nil {
		t.Fatal(err)
	}
	other, err := editor.Edit(otherPhoto, photoproof.Identity_Tr{}, photoproof.Identity_Tr_Params{})
	if err != nil {
		t.Fatal(err)
	}
	mixed := copyProof(same)
	mixed.Img.Tiles[0] = other.Img.Tiles[0]
	mixed.Proof.Tiles[0] = other.Proof.Tiles[0]
	if err := mixed.Verify(); err == nil {
		t.Fatal("image spliced from two photos verified")
	}
}

// Photograph holds its proof and pixels by reference: copy them before tampering, so
// the attacked copy doesn't also change the honest one.
func copyProof(p photoproof.Photograph) photoproof.Photograph {
	proof := *p.Proof
	p.Proof = &proof
	p.Img = p.Img.Clone()
	return p
}
