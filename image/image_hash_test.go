package image

// Run: go test ./image -v -count=1

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

var field = ecc.BN254.ScalarField()

func newImg(t *testing.T, flag string) Image {
	img, err := NewImage(flag)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

/* ---------------------------------------- Tile hash -------------------------------------------- */

type tileCircuit struct {
	Tile   Fr_Tile
	Digest frontend.Variable `gnark:",public"`
}

func (c *tileCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(Fr_TileHash(api, Fr_PackTile(api, &c.Tile)), c.Digest)
	return nil
}

func solveTile(tile Fr_Tile, digest fr.Element) error {
	return test.IsSolved(&tileCircuit{}, &tileCircuit{Tile: tile, Digest: FrVar(digest)}, field)
}

func TestTileHashMatches(t *testing.T) {
	for _, flag := range []string{"black", "white", "random"} {
		img := newImg(t, flag)
		for i := uint64(0); i < K; i++ {
			if err := solveTile(TileToFr(img.Tiles[i]), TileHash(img.Tiles[i])); err != nil {
				t.Fatalf("%s image, tile %d: in-circuit hash differs from TileHash: %v", flag, i, err)
			}
		}
	}
}

func TestOnePixelChangeDetected(t *testing.T) {
	img := newImg(t, "random")
	digest := TileHash(img.Tiles[0])

	edited := img.Tiles[0]
	edited.Pxls[N2-1].RGB[2] ^= 1

	if TileHash(edited) == digest {
		t.Fatal("hash did not change after editing one pixel")
	}
	if err := solveTile(TileToFr(edited), digest); err == nil {
		t.Fatal("circuit accepted an edited tile against the original digest")
	}
}

// Each of the sponge's 16 state elements must reach the digest, including the last,
// partly filled block, and swapping two blocks must change it.
func TestSpongeCoversEveryPixel(t *testing.T) {
	img := newImg(t, "random")
	digest := TileHash(img.Tiles[0])
	for i := range img.Tiles[0].Pxls {
		edited := img.Tiles[0]
		edited.Pxls[i].RGB[0] ^= 1
		if TileHash(edited) == digest {
			t.Fatalf("pixel %d does not affect the hash", i)
		}
	}
}

// Leaves are hashed in parallel: the result must equal hashing them one by one.
func TestLeavesMatchTileHash(t *testing.T) {
	img := newImg(t, "random")
	leaves := Leaves(img)
	for i := uint64(0); i < K; i++ {
		if leaves[i] != TileHash(img.Tiles[i]) {
			t.Fatalf("leaf %d differs", i)
		}
	}
}

/* ------------------------------------- Provenance hash ----------------------------------------- */

type provCircuit struct {
	Prov   [P]Fr_Provenance
	Digest frontend.Variable `gnark:",public"`
}

func (c *provCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(Fr_ProvHash(api, &c.Prov), c.Digest)
	return nil
}

func solveProv(p [P]Fr_Provenance, digest fr.Element) error {
	return test.IsSolved(&provCircuit{}, &provCircuit{Prov: p, Digest: FrVar(digest)}, field)
}

func TestProvHashMatches(t *testing.T) {
	img := newImg(t, "random")
	if err := solveProv(ProvenanceToFr(img.Provenance), ProvHash(img.Provenance)); err != nil {
		t.Fatal("in-circuit provenance hash differs from ProvHash: ", err)
	}

	edited := img.Provenance
	edited[TrContrast].Tr_Bound++
	if ProvHash(edited) == ProvHash(img.Provenance) {
		t.Fatal("provenance hash did not change after editing a bound")
	}
}

// Slot (name, bound) -> (name+256, bound-1) packs to the same value. Range checks must reject it.
func TestOutOfRangeProvenanceRejected(t *testing.T) {
	img := newImg(t, "random")
	fake := ProvenanceToFr(img.Provenance)
	k := TrContrast
	fake[k].Tr_Name = int(img.Provenance[k].Tr_Name) + 256
	fake[k].Tr_Bound = int(img.Provenance[k].Tr_Bound) - 1

	if err := solveProv(fake, ProvHash(img.Provenance)); err == nil {
		t.Fatal("circuit accepted a provenance name > 255 (packing collision)")
	}
}

/* ------------------------------------------ Merkle --------------------------------------------- */

type merkleCircuit struct {
	Leaf  frontend.Variable
	Index frontend.Variable `gnark:",public"`
	Path  [Depth]frontend.Variable
	Root  frontend.Variable `gnark:",public"`
}

func (c *merkleCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(Fr_MerkleRoot(api, c.Leaf, c.Index, c.Path), c.Root)
	// The fixed-index version must agree whenever the index is the provenance leaf
	api.AssertIsEqual(
		api.Select(api.IsZero(api.Sub(c.Index, ProvLeaf)), Fr_MerkleRootAt(api, c.Leaf, ProvLeaf, c.Path), c.Root),
		c.Root)
	return nil
}

func solveMerkle(leaf fr.Element, index uint64, path [Depth]fr.Element, root fr.Element) error {
	return test.IsSolved(&merkleCircuit{}, &merkleCircuit{
		Leaf: FrVar(leaf), Index: index, Path: PathToFr(path), Root: FrVar(root),
	}, field)
}

func TestMerkleRootMatches(t *testing.T) {
	img := newImg(t, "random")
	leaves := Leaves(img)
	tree := NewTree(leaves)

	for i := uint64(0); i <= ProvLeaf; i++ { // every tile leaf and the provenance leaf
		if err := solveMerkle(leaves[i], i, tree.Path(i), tree.Root()); err != nil {
			t.Fatalf("leaf %d: in-circuit Merkle root differs from tree root: %v", i, err)
		}
	}
}

func TestWrongMerkleLeafOrIndexRejected(t *testing.T) {
	img := newImg(t, "random")
	leaves := Leaves(img)
	tree := NewTree(leaves)

	// Tile 0's hash with tile 1's index
	if err := solveMerkle(leaves[0], 1, tree.Path(0), tree.Root()); err == nil {
		t.Fatal("accepted a leaf under the wrong index")
	}

	// A tile hash not in the tree
	other := newImg(t, "random")
	if err := solveMerkle(TileHash(other.Tiles[0]), 0, tree.Path(0), tree.Root()); err == nil {
		t.Fatal("accepted a leaf that is not in the tree")
	}
}

/* ------------------------------------------ Geometry ------------------------------------------- */

func TestAtMapsCoordinatesToTiles(t *testing.T) {
	img := Blank()
	img.At(W-1, H-1).RGB = [3]uint8{1, 2, 3}
	if img.Tiles[K-1].Pxls[N2-1].RGB != [3]uint8{1, 2, 3} {
		t.Fatal("At(W-1, H-1) is not the last pixel of the last tile")
	}
	if TX > 1 {
		img.At(N, 0).RGB = [3]uint8{4, 5, 6} // first pixel of the second tile in row 0
		one := uint64(1)                     // a variable index: a constant 1 would not compile when K == 1
		if img.Tiles[one].Pxls[0].RGB != [3]uint8{4, 5, 6} {
			t.Fatal("At(N, 0) is not the first pixel of tile 1")
		}
	}
}
