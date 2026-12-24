package image

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
)

// Returns the Gnark-friendly version of a tile.
func TileToFr(t Tile) Fr_Tile {
	var out Fr_Tile
	for i, px := range t.Pxls {
		out.Pxls[i] = Fr_Pixel{RGB: [3]frontend.Variable{px.RGB[0], px.RGB[1], px.RGB[2]}}
	}
	return out
}

// Returns a tile's packed pixels as circuit assignment values.
func PackedToFr(t Tile) [NbPxlElems]frontend.Variable {
	var out [NbPxlElems]frontend.Variable
	for i, e := range PackTile(t) {
		out[i] = FrVar(e)
	}
	return out
}

// Returns the Gnark-friendly version of a provenance.
func ProvenanceToFr(provenance [P]Provenance) [P]Fr_Provenance {
	var out [P]Fr_Provenance
	for i, v := range provenance {
		out[i] = Fr_Provenance{
			Tr_Name:  int(v.Tr_Name),
			Tr_Bound: int(v.Tr_Bound),
		}
	}
	return out
}

// Converts a field element to a circuit assignment value.
func FrVar(e fr.Element) frontend.Variable {
	return e.BigInt(new(big.Int))
}

// Converts a Merkle path to circuit assignment values.
func PathToFr(path [Depth]fr.Element) [Depth]frontend.Variable {
	var out [Depth]frontend.Variable
	for d, e := range path {
		out[d] = FrVar(e)
	}
	return out
}
