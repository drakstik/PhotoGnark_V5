package main

import (
	"github.com/drakstik/PhotoGnark_ACDF/examples"
	"github.com/drakstik/PhotoGnark_ACDF/photoproof"
)

func main() {
	photo, err := examples.TakePhoto_Example()
	if err != nil {
		return
	}

	// Identity edit
	examples.EditPhoto_Example(photo, photoproof.Identity_Tr{}, photoproof.Identity_Tr_Params{})

	// Contrast edit: α = 1.25 (320/256), β = -10
	examples.EditPhoto_Example(photo, photoproof.Contrast_Tr{}, photoproof.Contrast_Tr_Params{Alpha: 320, Beta: -10})
}
