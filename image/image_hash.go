package image

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	out_mimc "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/rangecheck"
)

/* --------------------------------------------- Packing ----------------------------------------------

An image is hashed as a fixed-length sequence of BN254 field elements:

	[ packed pixels (NbPxlElems elements) | provenance (2*P elements) ]

Pixels: each pixel is 24 bits (R<<16 | G<<8 | B). PxlPerElem = 10 pixels fit in
240 bits, below the ~254-bit field modulus, so packing never wraps around.
Inside a packed element, pixel j sits at bit offset 24*j.

Provenance: Tr_Name and Tr_Bound each get their own field element.

In-circuit, every RGB channel is range-checked to 8 bits. Without that check,
a prover could use e.g. (G-1, B+256) instead of (G, B) and get the same packed
value, i.e. a different "image" with the same hash.

Pixel locations are not hashed: they are fixed by the pixel's index, and the
circuit asserts Loc == (i % N, i / N) for every pixel.
----------------------------------------------------------------------------------------------------- */

const PxlPerElem uint64 = 10                                 // pixels per field element
const NbPxlElems uint64 = (N2 + PxlPerElem - 1) / PxlPerElem // field elements holding pixels
const NbHashElems uint64 = NbPxlElems + 2*P                  // total field elements hashed

/* ----------------------------------------- Out-of-circuit ------------------------------------------ */

// Returns the image as the fixed-length list of field elements, on the BN254 scalar field, called Fr in Gnark.
// These elements later get hashed by MiMC, into a single hash digest. This is an encoding function, not an encryption function.
// []fr.Element is fully reversible and not secret.
// The hash digest is non-reversible unless you have the original image; it's used for comparison.
// The signature is public and is a signed version of the hash digest.
// Anyone with a public key can check that a packed image ([]Fr.Element) they have is the one signed by a secure camera's public key.
func PackImage(img Image) []fr.Element {
	// elems is a list of field elements ([]fr.Elements), not one element.
	elems := make([]fr.Element, 0, NbHashElems)

	// PackImage returns NbHashElems field elements, and
	// MiMC turns that whole list into one field element, the digest.
	for e := uint64(0); e < NbPxlElems; e++ {
		acc := new(big.Int)
		for j := uint64(0); j < PxlPerElem; j++ {
			i := e*PxlPerElem + j
			if i >= N2 {
				break
			}
			rgb := img.Pxls[i].RGB
			px := uint64(rgb[0])<<16 | uint64(rgb[1])<<8 | uint64(rgb[2])
			acc.Or(acc, new(big.Int).Lsh(new(big.Int).SetUint64(px), uint(24*j)))
		}
		var fe fr.Element
		fe.SetBigInt(acc) // acc < 2^240, no reduction mod r
		elems = append(elems, fe)
	}

	// Provenance
	for _, prov := range img.Provenance {
		var name, bound fr.Element
		name.SetUint64(prov.Tr_Name)
		bound.SetUint64(prov.Tr_Bound)
		elems = append(elems, name, bound)
	}

	return elems
}

// Returns the MiMC digest of an Image (32 bytes, big-endian field element),
// after packing the image into an []fr.Element.
// This is Gnark's out-of-circuit hash function,
// which has an in-circuit equivalent MiMC function which gives the same value in-circuit,
// allowing for in-circuit and out-of-circuit comparison.
func ImageHash(img Image) []byte {
	h := out_mimc.NewMiMC()
	for _, fe := range PackImage(img) {
		b := fe.Marshal() // canonical 32-byte encoding, always < modulus
		h.Write(b)
	}
	return h.Sum(nil) // return the digest
}

/* ------------------------------------------- In-circuit -------------------------------------------- */

// Asserts that an Fr_Image is well formed:
//   - every RGB channel is in [0, 255]
//   - every pixel's location matches its index
func Fr_AssertWellFormed(api frontend.API, img Fr_Image) {
	rc := rangecheck.New(api)
	for i := uint64(0); i < N2; i++ {
		px := img.Pxls[i]
		// Each RGB value must be 8-bytes [0-255]
		for c := 0; c < 3; c++ {
			rc.Check(px.RGB[c], 8)
		}
		// Assert that the pixel's packed location is
		// matched with the pixel-location field element.
		// i.e. making sure the 1D pixel location == 2D pixel location
		api.AssertIsEqual(px.Loc.X, i%N)
		api.AssertIsEqual(px.Loc.Y, i/N)
	}
}

// In-circuit mirror of PackImage. Packing is a linear combination,
// so it adds no multiplication constraints.
func Fr_PackImage(api frontend.API, img Fr_Image) []frontend.Variable {
	elems := make([]frontend.Variable, 0, NbHashElems)

	for e := uint64(0); e < NbPxlElems; e++ {
		var acc frontend.Variable = 0
		for j := uint64(0); j < PxlPerElem; j++ {
			i := e*PxlPerElem + j
			if i >= N2 {
				break
			}
			rgb := img.Pxls[i].RGB
			// px = R*2^16 + G*2^8 + B
			px := api.Add(api.Mul(rgb[0], 1<<16), api.Mul(rgb[1], 1<<8), rgb[2])
			shift := new(big.Int).Lsh(big.NewInt(1), uint(24*j))
			acc = api.Add(acc, api.Mul(px, shift))
		}
		elems = append(elems, acc)
	}

	for _, prov := range img.Provenance {
		elems = append(elems, prov.Tr_Name, prov.Tr_Bound)
	}

	return elems
}

// Returns the MiMC digest of an Fr_Image. Equal to ImageHash() of the same image.
// Also asserts the image is well formed (see Fr_AssertWellFormed).
func Fr_ImageHash(api frontend.API, img Fr_Image) frontend.Variable {
	Fr_AssertWellFormed(api, img)

	h, err := mimc.NewMiMC(api)
	if err != nil {
		panic(err) // only fails for unsupported curves; BN254 is supported
	}
	h.Write(Fr_PackImage(api, img)...)
	return h.Sum() // The digest as a frontend.Variable, to be compared
}
