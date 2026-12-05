package image

import (
	"github.com/consensys/gnark/frontend"
)

// [Gnark-friendly] A pixel object that can be manipulated by Gnark circuits.
//
// No location field: a pixel's location is its array index (i = y*N + x),
// which is fixed when the circuit is compiled. Transformations that move
// pixels (flip, transpose, crop) compute indices in Go at compile time,
// so locations cost no witness values and no constraints.
type Fr_Pixel struct {
	RGB [3]frontend.Variable `gnark:",inherit"` // Array representation
}

// [Gnark-friendly] Object representing an Fr_Image's transformation bound credits.
type Fr_Provenance struct {
	Tr_Name  frontend.Variable
	Tr_Bound frontend.Variable
}

// [Gnark-friendly] An image object that can be manipulated by Gnark circuits
type Fr_Image struct {
	Pxls       [N2]Fr_Pixel     `gnark:",inherit"`
	Provenance [P]Fr_Provenance `gnark:",inherit"`
}
