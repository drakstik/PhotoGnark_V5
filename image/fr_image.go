package image

import (
	"github.com/consensys/gnark/frontend"
)

// [Gnark-friendly] A pixel object that can be manipulated by Gnark circuits.
type Fr_Pixel struct {
	RGB [3]frontend.Variable `gnark:",inherit"`
}

// [Gnark-friendly] A tile. No location fields: a pixel's location is its array
// index (y*N + x), fixed when the circuit is compiled, so locations cost nothing.
type Fr_Tile struct {
	Pxls [N2]Fr_Pixel `gnark:",inherit"`
}

// [Gnark-friendly] One provenance slot.
type Fr_Provenance struct {
	Tr_Name  frontend.Variable
	Tr_Bound frontend.Variable
}
