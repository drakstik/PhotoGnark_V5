package photoproof

import (
	"github.com/consensys/gnark/frontend"
	"github.com/drakstik/PhotoGnark_V5/image"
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

func (tr Fr_Identity_Tr) LinkParams() []frontend.Variable { return nil }

// Returns 1 if the input and output tile, and the input and output provenance, are identical.
//
// PhotoProof paper, Section V-E: "Identical images have the same pixel data as well
// as the same metadata." Hashes cover all pixels and provenance, so equal hashes =
// identical. Identity needs no budget: applying it changes nothing.
func (tr Fr_Identity_Tr) Check(api frontend.API, s Fr_Step) frontend.Variable {
	return api.Mul(api.IsZero(api.Sub(s.HIn, s.HOut)), api.IsZero(api.Sub(s.PIn, s.POut)))
}
