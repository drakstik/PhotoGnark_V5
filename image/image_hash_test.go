package image

// Run: go test ./image -v -count=1

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// Circuit: the hash of the (secret) image equals the public digest.
type hashCircuit struct {
	Img    Fr_Image
	Digest frontend.Variable `gnark:",public"`
}

func (c *hashCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(Fr_ImageHash(api, c.Img), c.Digest)
	return nil
}

func newImg(t *testing.T, flag string) Image {
	img, err := NewImage(flag)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func solve(img Fr_Image, digest []byte) error {
	return test.IsSolved(&hashCircuit{}, &hashCircuit{Img: img, Digest: digest}, ecc.BN254.ScalarField())
}

// In-circuit hash == out-of-circuit hash.
func TestHashMatches(t *testing.T) {
	for _, flag := range []string{"black", "white", "random"} {
		img := newImg(t, flag)
		if err := solve(ImageToFr(img), ImageHash(img)); err != nil {
			t.Fatalf("%s image: in-circuit hash differs from ImageHash: %v", flag, err)
		}
	}
}

// Changing one pixel must change the hash (out-of-circuit) and fail the circuit.
func TestOnePixelChangeDetected(t *testing.T) {
	img := newImg(t, "random")
	digest := ImageHash(img)

	edited := img
	edited.Pxls[N2-1].RGB[2] ^= 1 // flip the lowest bit of the last pixel's blue channel

	if string(ImageHash(edited)) == string(digest) {
		t.Fatal("hash did not change after editing one pixel")
	}
	if err := solve(ImageToFr(edited), digest); err == nil {
		t.Fatal("circuit accepted an edited image against the original digest")
	}
}

// Changing provenance must change the hash.
func TestProvenanceChangeDetected(t *testing.T) {
	img := newImg(t, "random")
	digest := ImageHash(img)

	edited := img
	edited.Provenance[0].Tr_Bound++

	if string(ImageHash(edited)) == string(digest) {
		t.Fatal("hash did not change after editing provenance")
	}
	if err := solve(ImageToFr(edited), digest); err == nil {
		t.Fatal("circuit accepted edited provenance against the original digest")
	}
}

// (G, B) -> (G-1, B+256) packs to the same value. The 8-bit range check must reject it.
func TestOutOfRangeChannelRejected(t *testing.T) {
	img := newImg(t, "white") // G = 255, so G-1 is valid
	digest := ImageHash(img)

	fake := ImageToFr(img)
	fake.Pxls[0].RGB[1] = 254
	fake.Pxls[0].RGB[2] = 255 + 256

	if err := solve(fake, digest); err == nil {
		t.Fatal("circuit accepted a pixel channel > 255 (packing collision)")
	}
}

// Swapping two pixels' locations must be rejected.
func TestWrongLocationRejected(t *testing.T) {
	img := newImg(t, "random")
	digest := ImageHash(img)

	fake := ImageToFr(img)
	fake.Pxls[0].Loc, fake.Pxls[1].Loc = fake.Pxls[1].Loc, fake.Pxls[0].Loc

	if err := solve(fake, digest); err == nil {
		t.Fatal("circuit accepted pixels with swapped locations")
	}
}
