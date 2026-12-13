package photoproof

import (
	"errors"
	"fmt"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_V5/image"
)

// Proof that a whole image is authentic: one Groth16 proof per tile, all sharing Link.
type ImageProof struct {
	Link  fr.Element
	Tiles [image.K]groth16.Proof
}

// Number of tile proofs computed at the same time. Each proof already uses every
// CPU core; running 2 or more at once can still help when the solver (single-threaded
// parts) is a large share. Each concurrent proof needs its own memory.
var ProveWorkers = 1

// Builds the circuit assignments (public + secret) of every tile, for:
// original --tr(params)--> out, with the given salt. Also returns the edit's Link.
func Assignments(original image.Image, original_sig []byte, admin_pk_bytes []byte,
	out image.Image, tr Transformation, params Parameters, salt fr.Element) ([image.K]PhotoGnark, fr.Element, error) {

	var all [image.K]PhotoGnark

	var sig eddsa.Signature
	sig.Assign(1, original_sig)

	var pk eddsa.PublicKey
	pk.Assign(1, admin_pk_bytes)

	tree := image.ImageTree(original)

	// Everything shared by all tiles.
	// Unselected transformations get flag 0 and harmless parameters
	// (every Check runs, so its helper values must still be valid).
	base := PhotoGnark{
		ProvDigest_out: image.FrVar(image.ProvHash(out.Provenance)),
		AdminPK:        pk,
		Prov_in:        image.ProvenanceToFr(original.Provenance),
		Prov_out:       image.ProvenanceToFr(out.Provenance),
		Path_prov:      image.PathToFr(tree.Path(image.ProvLeaf)),
		Sig_root:       sig,
		Salt:           image.FrVar(salt),
		Identity:       Fr_Identity_Tr{Flag: 0},
		Contrast:       Fr_Contrast_Tr{Flag: 0, Alpha: int(AlphaOne), BetaShift: BetaMax}, // α = 1, β = 0
	}

	// Set the flag (and parameters) of the applied transformation
	switch tr.GetName() {
	case "identity":
		base.Identity.Flag = 1

	case "contrast":
		p, ok := params.(Contrast_Tr_Params)
		if !ok {
			return all, fr.Element{}, errors.New("contrast: wrong parameter type")
		}
		if err := p.Validate(); err != nil {
			return all, fr.Element{}, err
		}
		base.Contrast = Fr_Contrast_Tr{
			Flag:      1,
			Alpha:     int(p.Alpha),
			BetaShift: int(p.Beta) + BetaMax,
		}

	default:
		return all, fr.Element{}, errors.New("unknown transformation: " + tr.GetName())
	}

	link, err := linkValue(tree.Root(), salt, &base)
	if err != nil {
		return all, fr.Element{}, err
	}
	base.Link = image.FrVar(link)

	// Per tile
	for i := uint64(0); i < image.K; i++ {
		a := base // arrays are copied by value
		a.TileIndex = i
		a.Digest_out = image.FrVar(image.TileHash(out.Tiles[i]))
		a.Tile_in = image.TileToFr(original.Tiles[i])
		a.Tile_out = image.TileToFr(out.Tiles[i])
		a.Path_tile = image.PathToFr(tree.Path(i))
		all[i] = a
	}

	return all, link, nil
}

// Out-of-circuit Link, computed from the same assignment values as the circuit's Fr_Link.
func linkValue(root, salt fr.Element, c *PhotoGnark) (fr.Element, error) {
	elems := []fr.Element{fr.NewElement(image.TagLink), root, salt}
	for _, tr := range c.transformations() {
		values := append([]frontend.Variable{tr.GetFlag()}, tr.LinkParams()...)
		for _, v := range values {
			var e fr.Element
			if _, err := e.SetInterface(v); err != nil {
				return fr.Element{}, fmt.Errorf("link value %v: %w", v, err)
			}
			elems = append(elems, e)
		}
	}
	return image.Hash(elems...), nil
}

// Proves that out = tr(original, params), where original is signed by the camera:
// one proof per tile, using the circuit compiled once by the Generator (pk.CCS).
func ProveImage(pk ProverKeys, original image.Image, original_sig []byte,
	out image.Image, tr Transformation, params Parameters) (ImageProof, error) {

	if pk.CCS == nil {
		return ImageProof{}, errors.New("prover keys have no compiled circuit (CCS)")
	}

	var salt fr.Element
	if _, err := salt.SetRandom(); err != nil {
		return ImageProof{}, err
	}

	assignments, link, err := Assignments(original, original_sig, pk.Original_PublicKey.Bytes(), out, tr, params, salt)
	if err != nil {
		return ImageProof{}, err
	}

	proof := ImageProof{Link: link}
	var errs [image.K]error

	workers := ProveWorkers
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan uint64)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				witness, err := frontend.NewWitness(&assignments[i], ecc.BN254.ScalarField())
				if err != nil {
					errs[i] = err
					continue
				}
				proof.Tiles[i], errs[i] = groth16.Prove(pk.CCS, pk.ProvingKey, witness)
			}
		}()
	}
	for i := uint64(0); i < image.K; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			return ImageProof{}, fmt.Errorf("tile %d: %w", i, err)
		}
	}
	return proof, nil
}
