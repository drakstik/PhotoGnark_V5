package photoproof

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/rangecheck"
	"github.com/drakstik/PhotoGnark_ACDF/image"
)

/*
Contrast/brightness adjustment, PhotoProof paper Section V-E:

	"Given α, β, each pixel of the input image undergoes the transformation αx + β,
	 where negative values are kept 0 and overflows are set to 255.
	 The following conditions are checked: 0 ≤ α ≤ 255, |β| ≤ 255."

α is fixed-point with 8 fractional bits: Alpha = round(α · 256), so Alpha = 256 means α = 1.0.
Each channel x becomes:

	y = clamp( floor(Alpha · x / 256) + β, 0, 255 )

Budget: each contrast adjustment spends 1 from Provenance[TrContrast].Tr_Bound.
An image whose budget is 0 cannot be contrast-adjusted again.
*/

const AlphaBits = 16        // Alpha in [0, 2^16): α in [0, 256)
const AlphaOne uint16 = 256 // Alpha value for α = 1.0
const BetaMax = 255         // |β| ≤ 255

/*------------------------------------------- Out-of-circuit -------------------------------------------*/

type Contrast_Tr_Params struct {
	Alpha uint16 // α · 256
	Beta  int16  // β, in [-255, 255]
}

func (p Contrast_Tr_Params) GetName() string { return "contrast" }

func (p Contrast_Tr_Params) Validate() error {
	if p.Beta < -BetaMax || p.Beta > BetaMax {
		return errors.New("contrast: beta must be in [-255, 255]")
	}
	return nil
}

// Contrast applied to one channel value.
func ContrastChannel(x uint8, p Contrast_Tr_Params) uint8 {
	s := int(uint32(p.Alpha)*uint32(x)/256) + int(p.Beta)
	if s < 0 {
		return 0
	}
	if s > 255 {
		return 255
	}
	return uint8(s)
}

type Contrast_Tr struct{}

func (tr Contrast_Tr) GetName() string { return "contrast" }

// Applies contrast to every channel of every pixel and spends 1 contrast budget.
func (tr Contrast_Tr) Apply(img image.Image, params Parameters) (image.Image, error) {
	p, ok := params.(Contrast_Tr_Params)
	if !ok {
		return image.Image{}, errors.New("contrast: wrong parameter type")
	}
	if err := p.Validate(); err != nil {
		return image.Image{}, err
	}
	if img.Provenance[image.TrContrast].Tr_Bound == 0 {
		return image.Image{}, errors.New("contrast: budget used up")
	}

	out := img // arrays are copied by value
	for i := range out.Pxls {
		for c := 0; c < 3; c++ {
			out.Pxls[i].RGB[c] = ContrastChannel(img.Pxls[i].RGB[c], p)
		}
	}
	out.Provenance[image.TrContrast].Tr_Bound--

	return out, nil
}

/*--------------------------------------------- Hints --------------------------------------------------
Hints compute helper values outside the circuit; the circuit then checks them.
They must be registered so the solver can find them when proving.
------------------------------------------------------------------------------------------------------*/

func init() {
	solver.RegisterHint(divBy256Hint, clampHint)
}

// inputs: t.  outputs: q = t / 256, r = t % 256
func divBy256Hint(_ *big.Int, inputs []*big.Int, outputs []*big.Int) error {
	outputs[0].Rsh(inputs[0], 8)
	outputs[1].And(inputs[0], big.NewInt(255))
	return nil
}

// inputs: sShift = s + 255.  outputs: isNeg = (s < 0), isBig = (s > 255)
func clampHint(_ *big.Int, inputs []*big.Int, outputs []*big.Int) error {
	s := new(big.Int).Sub(inputs[0], big.NewInt(255))
	outputs[0].SetUint64(0)
	outputs[1].SetUint64(0)
	if s.Sign() < 0 {
		outputs[0].SetUint64(1)
	}
	if s.Cmp(big.NewInt(255)) > 0 {
		outputs[1].SetUint64(1)
	}
	return nil
}

/*--------------------------------------------- In-circuit ---------------------------------------------*/

type Fr_Contrast_Tr struct {
	Flag      frontend.Variable
	Alpha     frontend.Variable // α · 256, in [0, 2^16)
	BetaShift frontend.Variable // β + 255, in [0, 510]; keeps every witness value non-negative
}

func (tr Fr_Contrast_Tr) GetFlag() frontend.Variable { return tr.Flag }

// Returns 1 if out = contrast(in) with (Alpha, β), every pixel and provenance slot
// is correct, and the contrast budget was available and spent by exactly 1. Else 0.
//
// Asserts only facts any honest prover can satisfy (parameter ranges, helper
// values), so it is safe to run when another transformation is selected.
func (tr Fr_Contrast_Tr) Check(api frontend.API, in, out *image.Fr_Image, hIn, hOut frontend.Variable) frontend.Variable {
	rc := rangecheck.New(api)

	// Parameter ranges (paper: 0 ≤ α ≤ 255, |β| ≤ 255)
	rc.Check(tr.Alpha, AlphaBits)
	rc.Check(tr.BetaShift, 9)
	rc.Check(api.Sub(2*BetaMax, tr.BetaShift), 9) // BetaShift ≤ 510

	oks := make([]frontend.Variable, 0, 3*image.N2+2*image.P)

	// 1. Pixels: out channel == clamp(floor(Alpha·x/256) + β)
	for i := uint64(0); i < image.N2; i++ {
		for c := 0; c < 3; c++ {
			expected := contrastChannel(api, rc, in.Pxls[i].RGB[c], tr.Alpha, tr.BetaShift)
			oks = append(oks, api.IsZero(api.Sub(out.Pxls[i].RGB[c], expected)))
		}
	}

	// 2. Provenance: every slot unchanged, except the contrast budget which drops by 1
	for k := uint64(0); k < image.P; k++ {
		oks = append(oks, api.IsZero(api.Sub(out.Provenance[k].Tr_Name, in.Provenance[k].Tr_Name)))

		if k == image.TrContrast {
			// out.bound == in.bound - 1
			oks = append(oks, api.IsZero(api.Sub(out.Provenance[k].Tr_Bound, api.Sub(in.Provenance[k].Tr_Bound, 1))))
		} else {
			oks = append(oks, api.IsZero(api.Sub(out.Provenance[k].Tr_Bound, in.Provenance[k].Tr_Bound)))
		}
	}

	// 3. Budget available: in.bound != 0
	budgetLeft := api.Sub(1, api.IsZero(in.Provenance[image.TrContrast].Tr_Bound))

	return api.Mul(allOnes(api, oks), budgetLeft)
}

// Expected output of one channel x (already range-checked to 8 bits by the image hash).
func contrastChannel(api frontend.API, rc frontend.Rangechecker, x, alpha, betaShift frontend.Variable) frontend.Variable {
	// t = Alpha · x < 2^24
	t := api.Mul(alpha, x)

	// q = floor(t / 256): prover supplies q, r; circuit checks t = 256q + r with r < 256
	qr, err := api.Compiler().NewHint(divBy256Hint, 2, t)
	if err != nil {
		panic(err)
	}
	q, r := qr[0], qr[1]
	api.AssertIsEqual(t, api.Add(api.Mul(q, 256), r))
	rc.Check(q, 16)
	rc.Check(r, 8)

	// sShift = q + β + 255 = s + 255, always in [0, 2^17)
	sShift := api.Add(q, betaShift)

	// Clamp: prover supplies isNeg (s < 0) and isBig (s > 255); circuit checks them
	bits, err := api.Compiler().NewHint(clampHint, 2, sShift)
	if err != nil {
		panic(err)
	}
	isNeg, isBig := bits[0], bits[1]
	api.AssertIsBoolean(isNeg)
	api.AssertIsBoolean(isBig)

	// isNeg = 1  =>  254 - sShift ≥ 0   (s ≤ -1)
	// isNeg = 0  =>  sShift - 255 ≥ 0   (s ≥ 0)
	d := api.Sub(sShift, 255)
	rc.Check(api.Add(d, api.Mul(isNeg, api.Neg(api.Add(api.Mul(d, 2), 1)))), 17)

	// isBig = 1  =>  sShift - 511 ≥ 0   (s ≥ 256)
	// isBig = 0  =>  510 - sShift ≥ 0   (s ≤ 255)
	e := api.Sub(sShift, 511)
	rc.Check(api.Add(api.Neg(api.Add(e, 1)), api.Mul(isBig, api.Add(api.Mul(e, 2), 1))), 17)

	// y = 0 if s < 0;  255 if s > 255;  s otherwise
	inRange := api.Mul(api.Sub(1, isNeg), api.Sub(1, isBig))
	return api.Add(api.Mul(inRange, d), api.Mul(isBig, 255))
}
