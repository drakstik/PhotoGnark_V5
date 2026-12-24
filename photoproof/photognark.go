package photoproof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_V5/image"
)

/*
PhotoGnark compliance predicate: one proof per tile (single-hop, before recursion).

The camera signs the Merkle root of its image (all tile hashes + the provenance hash).
An edit produces K tile proofs. Tile proof i states:

	"I know an image signed by the camera (AdminPK), whose tile i, under one permissible
	 transformation, becomes the tile with hash Digest_out; and whose provenance, under
	 the same transformation, becomes the provenance with hash ProvDigest_out.
	 Link = H(TagLink, signed root, Salt, transformation flags and parameters)."

The verifier computes Digest_out for each tile and ProvDigest_out from the image it is
shown, and requires all K proofs to carry the same Link. Since the salt is random per
edit, Link reveals neither the original (its root) nor the edit's parameters, but it
ties all tiles to one original and one edit: tiles from different photos or different
edits cannot be spliced together.
*/
type PhotoGnark struct {
	// Public
	TileIndex      frontend.Variable `gnark:",public"` // which tile this proof is for
	Digest_out     frontend.Variable `gnark:",public"` // TileHash of the output tile
	ProvDigest_out frontend.Variable `gnark:",public"` // ProvHash of the output provenance
	Link           frontend.Variable `gnark:",public"` // same for every tile of one edit
	AdminPK        eddsa.PublicKey   `gnark:",public"` // camera key

	// Secret
	Tile_in image.Fr_Tile `gnark:",secret"`
	// The output tile, already packed (10 pixels per element). The circuit never needs
	// its separate channels, and leaving them out makes proofs faster.
	Tile_out  [image.NbPxlElems]frontend.Variable `gnark:",secret"`
	Prov_in   [image.P]image.Fr_Provenance        `gnark:",secret"`
	Prov_out  [image.P]image.Fr_Provenance        `gnark:",secret"`
	Path_tile [image.Depth]frontend.Variable      `gnark:",secret"` // Merkle path of tile TileIndex
	Path_prov [image.Depth]frontend.Variable      `gnark:",secret"` // Merkle path of the provenance leaf
	Sig_root  eddsa.Signature                     `gnark:",secret"` // camera signature over the root
	Salt      frontend.Variable                   `gnark:",secret"` // random per edit, hides Link's contents

	/* Permissible transformations. Exactly one must have Flag = 1. */
	Identity Fr_Identity_Tr `gnark:",secret"`
	Contrast Fr_Contrast_Tr `gnark:",secret"`
}

func (circuit *PhotoGnark) Define(api frontend.API) error {
	// 1. Hash the tiles and provenances once each.
	//    Tile channels are not range-checked here; see Fr_Transformation.Check.
	hIn := image.Fr_TileHash(api, image.Fr_PackTile(api, &circuit.Tile_in))
	hOut := image.Fr_TileHash(api, circuit.Tile_out[:])
	pIn := image.Fr_ProvHash(api, &circuit.Prov_in)
	pOut := image.Fr_ProvHash(api, &circuit.Prov_out)

	// 2. The outputs are what the verifier is looking at
	api.AssertIsEqual(hOut, circuit.Digest_out)
	api.AssertIsEqual(pOut, circuit.ProvDigest_out)

	// 3. The input tile and input provenance are leaves of the same Merkle root...
	root := image.Fr_MerkleRoot(api, hIn, circuit.TileIndex, circuit.Path_tile)
	api.AssertIsEqual(image.Fr_MerkleRootAt(api, pIn, image.ProvLeaf, circuit.Path_prov), root)

	// 4. ...which the camera signed
	Verify_Signature(api, root, circuit.Sig_root, circuit.AdminPK)

	// 5. Link binds this proof to the root, the salt and the transformation's parameters
	api.AssertIsEqual(circuit.Link, Fr_Link(api, root, circuit.Salt, circuit.transformations()))

	// 6. Exactly one permissible transformation turns the inputs into the outputs
	Check_Transformation(api, circuit, Fr_Step{
		TileIn: &circuit.Tile_in, PackedOut: circuit.Tile_out[:],
		ProvIn: &circuit.Prov_in, ProvOut: &circuit.Prov_out,
		HIn: hIn, HOut: hOut, PIn: pIn, POut: pOut,
	})

	return nil
}

// List of all permissible transformations in the circuit.
// Add new transformations here (and as fields of PhotoGnark).
func (circuit *PhotoGnark) transformations() []Fr_Transformation {
	return []Fr_Transformation{
		circuit.Identity,
		circuit.Contrast,
	}
}

// Link = H(TagLink, root, salt, then for each transformation: flag, its LinkParams...)
func Fr_Link(api frontend.API, root, salt frontend.Variable, trs []Fr_Transformation) frontend.Variable {
	elems := []frontend.Variable{image.TagLink, root, salt}
	for _, tr := range trs {
		elems = append(elems, tr.GetFlag())
		elems = append(elems, tr.LinkParams()...)
	}
	return image.Fr_Hash(api, elems...)
}

// Asserts that exactly one transformation is selected, and that it holds.
//
// Each Check() returns 0/1 and must NOT assert image relations, because every
// Check() runs for every proof (circuits have no if/else). Only the selected
// transformation's result counts:
//
//	sum(flag_i)          == 1   exactly one transformation selected
//	sum(flag_i * ok_i)   == 1   and it holds
func Check_Transformation(api frontend.API, circuit *PhotoGnark, s Fr_Step) {
	var nbFlags frontend.Variable = 0
	var nbOk frontend.Variable = 0

	for _, tr := range circuit.transformations() {
		flag := tr.GetFlag()
		api.AssertIsBoolean(flag)

		ok := tr.Check(api, s)

		nbFlags = api.Add(nbFlags, flag)
		nbOk = api.Add(nbOk, api.Mul(flag, ok))
	}

	api.AssertIsEqual(nbFlags, 1)
	api.AssertIsEqual(nbOk, 1)
}
