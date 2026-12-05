package photoproof

// Constraint-level tests (no proof generation, fast).
// Run: go test ./photoproof -v -count=1

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/test"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

/* ------------------------------------------- Helpers ------------------------------------------- */

// A camera key, an image signed by it, and the signature.
func signedImage(t *testing.T, flag string, contrastBudget uint64) (User, image.Image, []byte) {
	admin := NewUser()
	img, err := image.NewImage(flag)
	if err != nil {
		t.Fatal(err)
	}
	img.Provenance[image.TrContrast].Tr_Bound = contrastBudget
	sig, err := admin.Sign(img)
	if err != nil {
		t.Fatal(err)
	}
	return admin, img, sig
}

func solve(a PhotoGnark) error {
	return test.IsSolved(&PhotoGnark{}, &a, ecc.BN254.ScalarField())
}

func assign(t *testing.T, admin User, original image.Image, sig []byte, out image.Image,
	tr Transformation, params Parameters) PhotoGnark {
	a, err := Assignment(original, sig, admin.PublicKey.Bytes(), out, tr, params)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func mustApply(t *testing.T, tr Transformation, img image.Image, params Parameters) image.Image {
	out, err := tr.Apply(img, params)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var id, idP = Identity_Tr{}, Identity_Tr_Params{}

/* ------------------------------------------- Identity ------------------------------------------ */

func TestHonestIdentity(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	if err := solve(assign(t, admin, img, sig, img, id, idP)); err != nil {
		t.Fatal("honest identity proof rejected: ", err)
	}
}

// Public digest of a different image than Img_out
func TestWrongDigestRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assign(t, admin, img, sig, img, id, idP)

	other, _ := image.NewImage("random")
	a.Digest_out = image.ImageHash(other)

	if err := solve(a); err == nil {
		t.Fatal("accepted a digest that does not match Img_out")
	}
}

// Original signed by someone other than the camera
func TestForgedSignatureRejected(t *testing.T) {
	admin, img, _ := signedImage(t, "random", image.ContrastBudget)
	forgedSig, _ := NewUser().Sign(img)

	if err := solve(assign(t, admin, img, forgedSig, img, id, idP)); err == nil {
		t.Fatal("accepted an image not signed by the camera")
	}
}

// "Identity" claimed, but the output image differs from the original
func TestEditedImageRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	edited := img
	edited.Pxls[3].RGB[1] ^= 1

	if err := solve(assign(t, admin, img, sig, edited, id, idP)); err == nil {
		t.Fatal("identity accepted a modified image")
	}
}

func TestNoTransformationRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assign(t, admin, img, sig, img, id, idP)
	a.Identity.Flag = 0

	if err := solve(a); err == nil {
		t.Fatal("accepted a proof with no transformation selected")
	}
}

func TestNonBooleanFlagRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assign(t, admin, img, sig, img, id, idP)
	a.Identity.Flag = 2

	if err := solve(a); err == nil {
		t.Fatal("accepted a non-boolean transformation flag")
	}
}

/* ------------------------------------------- Contrast ------------------------------------------ */

// Honest contrast edits, including clamping at 0 and 255
func TestHonestContrast(t *testing.T) {
	cases := []struct {
		name string
		p    Contrast_Tr_Params
	}{
		{"alpha=1 beta=0 (no change)", Contrast_Tr_Params{Alpha: 256, Beta: 0}},
		{"alpha=1.25 beta=-10", Contrast_Tr_Params{Alpha: 320, Beta: -10}},
		{"alpha=0.5 beta=40", Contrast_Tr_Params{Alpha: 128, Beta: 40}},
		{"clamp high: alpha=3 beta=100", Contrast_Tr_Params{Alpha: 768, Beta: 100}},
		{"clamp low: alpha=0.2 beta=-255", Contrast_Tr_Params{Alpha: 51, Beta: -255}},
		{"max alpha", Contrast_Tr_Params{Alpha: 65535, Beta: 255}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			admin, img, sig := signedImage(t, "random", image.ContrastBudget)
			out := mustApply(t, Contrast_Tr{}, img, c.p)
			if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, c.p)); err != nil {
				t.Fatal("honest contrast rejected: ", err)
			}
		})
	}
}

// Last unit of budget can be spent
func TestContrastLastBudget(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 300, Beta: 5}
	admin, img, sig := signedImage(t, "random", 1)
	out := mustApply(t, Contrast_Tr{}, img, p)
	if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, p)); err != nil {
		t.Fatal("spending the last budget unit rejected: ", err)
	}
}

// One output channel off by one
func TestContrastWrongPixelRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 320, Beta: -10}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, Contrast_Tr{}, img, p)
	out.Pxls[7].RGB[2] ^= 1

	if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, p)); err == nil {
		t.Fatal("contrast accepted a wrong output pixel")
	}
}

// Output made with beta=-10, circuit told beta=-9
func TestContrastWrongParamsRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, Contrast_Tr{}, img, Contrast_Tr_Params{Alpha: 320, Beta: -10})

	if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, Contrast_Tr_Params{Alpha: 320, Beta: -9})); err == nil {
		t.Fatal("contrast accepted parameters that don't match the output")
	}
}

// Pixels correct, but budget not spent
func TestContrastBudgetNotSpentRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 320, Beta: -10}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, Contrast_Tr{}, img, p)
	out.Provenance[image.TrContrast].Tr_Bound++ // undo the spend

	if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, p)); err == nil {
		t.Fatal("contrast accepted an output that did not spend budget")
	}
}

// Another provenance slot changed
func TestContrastOtherProvenanceChangedRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 320, Beta: -10}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, Contrast_Tr{}, img, p)
	out.Provenance[5].Tr_Bound = 99

	if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, p)); err == nil {
		t.Fatal("contrast accepted a change to another provenance slot")
	}
}

// Budget already 0
func TestContrastNoBudgetRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 320, Beta: -10}
	admin, img, sig := signedImage(t, "random", 0)

	if _, err := (Contrast_Tr{}).Apply(img, p); err == nil {
		t.Fatal("Apply allowed contrast with no budget")
	}

	// Build the output by hand: correct pixels, budget left at 0
	withBudget := img
	withBudget.Provenance[image.TrContrast].Tr_Bound = 1
	out := mustApply(t, Contrast_Tr{}, withBudget, p) // bound 1 -> 0

	if err := solve(assign(t, admin, img, sig, out, Contrast_Tr{}, p)); err == nil {
		t.Fatal("circuit allowed contrast with no budget")
	}
}

// beta outside [-255, 255]
func TestContrastBetaOutOfRangeRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 256, Beta: 0}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, Contrast_Tr{}, img, p)

	a := assign(t, admin, img, sig, out, Contrast_Tr{}, p)
	a.Contrast.BetaShift = 600 // beta = 345

	if err := solve(a); err == nil {
		t.Fatal("contrast accepted beta > 255")
	}
	if err := (Contrast_Tr_Params{Alpha: 256, Beta: 300}).Validate(); err == nil {
		t.Fatal("Validate accepted beta > 255")
	}
}

// Contrast claimed, but identity flag also set
func TestTwoTransformationsRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 320, Beta: -10}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, Contrast_Tr{}, img, p)

	a := assign(t, admin, img, sig, out, Contrast_Tr{}, p)
	a.Identity.Flag = 1

	if err := solve(a); err == nil {
		t.Fatal("accepted two transformation flags at once")
	}
}
