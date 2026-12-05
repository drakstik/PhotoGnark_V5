package photoproof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

/*--------------------------------------------Identity Transformation--------------------------------------------*/

type Identity_Tr_Params struct{}

func (params Identity_Tr_Params) GetName() string { return "identity" }

// An "identity" transformation returns the same image (pixels and provenance).
type Identity_Tr struct{}

func (tr Identity_Tr) GetName() string { return "identity" }

func (tr Identity_Tr) Apply(img image.Image, params Parameters) (image.Image, error) {
	return img, nil
}

/*------------------------------------Gnark-Friendly Identity Transformation-------------------------------------*/

type Fr_Identity_Tr struct {
	Flag frontend.Variable
}

func (tr Fr_Identity_Tr) GetFlag() frontend.Variable { return tr.Flag }

// Returns 1 if in and out are identical, else 0.
//
// PhotoProof paper, Section V-E: "Identical images have the same pixel data as well
// as the same metadata." The image hash covers all pixels and provenance, so equal
// hashes = identical images. Identity needs no budget: applying it changes nothing.
func (tr Fr_Identity_Tr) Check(api frontend.API, in, out *image.Fr_Image, hIn, hOut frontend.Variable) frontend.Variable {
	return api.IsZero(api.Sub(hIn, hOut))
}
