package photoproof

// Constraint-level tests (no proof generation, fast).
// Run: go test ./photoproof -v -count=1

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/test"
	"github.com/drakstik/PhotoGnark_V5/image"
)

/* ------------------------------------------- Helpers ------------------------------------------- */

// A camera key, an image signed by it (with the given contrast budget), and the signature.
func signedImage(t *testing.T, flag string, contrastBudget uint16) (User, image.Image, []byte) {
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

func randomSalt(t *testing.T) fr.Element {
	var s fr.Element
	if _, err := s.SetRandom(); err != nil {
		t.Fatal(err)
	}
	return s
}

// Assignments of every tile for original --tr--> out.
func assignAll(t *testing.T, admin User, original image.Image, sig []byte, out image.Image,
	tr Transformation, params Parameters) [image.K]PhotoGnark {
	all, _, err := Assignments(original, sig, admin.PublicKey.Bytes(), out, tr, params, randomSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// Assignment of the last tile (exercises a non-zero tile index).
func assignLast(t *testing.T, admin User, original image.Image, sig []byte, out image.Image,
	tr Transformation, params Parameters) PhotoGnark {
	return assignAll(t, admin, original, sig, out, tr, params)[image.K-1]
}

func mustApply(t *testing.T, tr Transformation, img image.Image, params Parameters) image.Image {
	out, err := tr.Apply(img, params)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Recomputes a.Link after a test changes flags or parameters, so the test exercises
// the check it targets, not the Link check.
func relink(t *testing.T, a *PhotoGnark, original image.Image) {
	var salt fr.Element
	salt.SetBigInt(a.Salt.(*big.Int))
	link, err := linkValue(image.ImageTree(original).Root(), salt, a)
	if err != nil {
		t.Fatal(err)
	}
	a.Link = image.FrVar(link)
}

var id, idP = Identity_Tr{}, Identity_Tr_Params{}
var ct = Contrast_Tr{}
var ctP = Contrast_Tr_Params{Alpha: 320, Beta: -10}

/* ------------------------------------------- Identity ------------------------------------------ */

func TestHonestIdentityAllTiles(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	for i, a := range assignAll(t, admin, img, sig, img, id, idP) {
		if err := solve(a); err != nil {
			t.Fatalf("tile %d: honest identity proof rejected: %v", i, err)
		}
	}
}

// Public digest of a different tile than Tile_out
func TestWrongDigestRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignLast(t, admin, img, sig, img, id, idP)

	other, _ := image.NewImage("random")
	a.Digest_out = image.FrVar(image.TileHash(other.Tiles[0]))

	if err := solve(a); err == nil {
		t.Fatal("accepted a digest that does not match Tile_out")
	}
}

// Public provenance digest that does not match Prov_out
func TestWrongProvDigestRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignLast(t, admin, img, sig, img, id, idP)

	refunded := img.Provenance
	refunded[image.TrContrast].Tr_Bound++
	a.ProvDigest_out = image.FrVar(image.ProvHash(refunded))

	if err := solve(a); err == nil {
		t.Fatal("accepted a provenance digest that does not match Prov_out")
	}
}

// Root signed by someone other than the camera
func TestForgedSignatureRejected(t *testing.T) {
	admin, img, _ := signedImage(t, "random", image.ContrastBudget)
	forgedSig, _ := NewUser().Sign(img)

	if err := solve(assignLast(t, admin, img, forgedSig, img, id, idP)); err == nil {
		t.Fatal("accepted an image not signed by the camera")
	}
}

// Tile 0's proof data, claimed as another tile
func TestWrongTileIndexRejected(t *testing.T) {
	if image.K < 2 {
		t.Skip("needs at least 2 tiles")
	}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignAll(t, admin, img, sig, img, id, idP)[0]
	a.TileIndex = 1

	if err := solve(a); err == nil {
		t.Fatal("accepted a tile under the wrong index")
	}
}

// Tampered Merkle path
func TestWrongMerklePathRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignLast(t, admin, img, sig, img, id, idP)
	a.Path_tile[0] = 12345

	if err := solve(a); err == nil {
		t.Fatal("accepted a wrong Merkle path")
	}
}

// Link that does not match the root, salt and transformation
func TestWrongLinkRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignLast(t, admin, img, sig, img, id, idP)
	b := assignLast(t, admin, img, sig, img, id, idP) // same edit, different salt
	a.Link = b.Link

	if err := solve(a); err == nil {
		t.Fatal("accepted a Link made with a different salt")
	}
}

// "Identity" claimed, but the output tile differs from the original
func TestEditedTileRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	edited := img
	edited.Tiles[image.K-1].Pxls[3].RGB[1] ^= 1

	if err := solve(assignLast(t, admin, img, sig, edited, id, idP)); err == nil {
		t.Fatal("identity accepted a modified tile")
	}
}

func TestNoTransformationRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignLast(t, admin, img, sig, img, id, idP)
	a.Identity.Flag = 0
	relink(t, &a, img)

	if err := solve(a); err == nil {
		t.Fatal("accepted a proof with no transformation selected")
	}
}

func TestNonBooleanFlagRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	a := assignLast(t, admin, img, sig, img, id, idP)
	a.Identity.Flag = 2
	relink(t, &a, img)

	if err := solve(a); err == nil {
		t.Fatal("accepted a non-boolean transformation flag")
	}
}

/* ------------------------------------------- Contrast ------------------------------------------ */

// Honest contrast edits on every tile, including clamping at 0 and 255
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
			out := mustApply(t, ct, img, c.p)
			for i, a := range assignAll(t, admin, img, sig, out, ct, c.p) {
				if err := solve(a); err != nil {
					t.Fatalf("tile %d: honest contrast rejected: %v", i, err)
				}
			}
		})
	}
}

// Last unit of budget can be spent
func TestContrastLastBudget(t *testing.T) {
	admin, img, sig := signedImage(t, "random", 1)
	out := mustApply(t, ct, img, ctP)
	if err := solve(assignLast(t, admin, img, sig, out, ct, ctP)); err != nil {
		t.Fatal("spending the last budget unit rejected: ", err)
	}
}

// One output channel off by one
func TestContrastWrongPixelRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, ctP)
	out.Tiles[image.K-1].Pxls[7].RGB[2] ^= 1

	if err := solve(assignLast(t, admin, img, sig, out, ct, ctP)); err == nil {
		t.Fatal("contrast accepted a wrong output pixel")
	}
}

// Output made with beta=-10, circuit told beta=-9
func TestContrastWrongParamsRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, ctP)

	if err := solve(assignLast(t, admin, img, sig, out, ct, Contrast_Tr_Params{Alpha: 320, Beta: -9})); err == nil {
		t.Fatal("contrast accepted parameters that don't match the output")
	}
}

// Pixels correct, but budget not spent
func TestContrastBudgetNotSpentRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, ctP)
	out.Provenance[image.TrContrast].Tr_Bound++ // undo the spend

	if err := solve(assignLast(t, admin, img, sig, out, ct, ctP)); err == nil {
		t.Fatal("contrast accepted an output that did not spend budget")
	}
}

// Another provenance slot changed
func TestContrastOtherProvenanceChangedRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, ctP)
	out.Provenance[5].Tr_Bound = 99

	if err := solve(assignLast(t, admin, img, sig, out, ct, ctP)); err == nil {
		t.Fatal("contrast accepted a change to another provenance slot")
	}
}

// Budget already 0
func TestContrastNoBudgetRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", 0)

	if _, err := ct.Apply(img, ctP); err == nil {
		t.Fatal("Apply allowed contrast with no budget")
	}

	// Build the output by hand: correct pixels, budget left at 0
	withBudget := img
	withBudget.Provenance[image.TrContrast].Tr_Bound = 1
	out := mustApply(t, ct, withBudget, ctP) // bound 1 -> 0

	if err := solve(assignLast(t, admin, img, sig, out, ct, ctP)); err == nil {
		t.Fatal("circuit allowed contrast with no budget")
	}
}

// beta outside [-255, 255]
func TestContrastBetaOutOfRangeRejected(t *testing.T) {
	p := Contrast_Tr_Params{Alpha: 256, Beta: 0}
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, p)

	a := assignLast(t, admin, img, sig, out, ct, p)
	a.Contrast.BetaShift = 600 // beta = 345
	relink(t, &a, img)

	if err := solve(a); err == nil {
		t.Fatal("contrast accepted beta > 255")
	}
	if err := (Contrast_Tr_Params{Alpha: 256, Beta: 300}).Validate(); err == nil {
		t.Fatal("Validate accepted beta > 255")
	}
}

// Contrast claimed, but identity flag also set
func TestTwoTransformationsRejected(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, ctP)

	a := assignLast(t, admin, img, sig, out, ct, ctP)
	a.Identity.Flag = 1
	relink(t, &a, img)

	if err := solve(a); err == nil {
		t.Fatal("accepted two transformation flags at once")
	}
}

// relink must leave an honest assignment valid (guards the helper itself)
func TestRelinkKeepsHonestProof(t *testing.T) {
	admin, img, sig := signedImage(t, "random", image.ContrastBudget)
	out := mustApply(t, ct, img, ctP)
	a := assignLast(t, admin, img, sig, out, ct, ctP)
	relink(t, &a, img)
	if err := solve(a); err != nil {
		t.Fatal("relink broke an honest proof: ", err)
	}
}
