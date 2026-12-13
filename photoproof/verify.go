package photoproof

import (
	"fmt"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/drakstik/PhotoGnark_V5/image"
)

// Verifies that img is authentic, using only public data: the image itself,
// its proof, and the verifying keys.
//
// Every tile proof is checked against the hash of the tile the verifier sees, the
// hash of the provenance it sees, and the same Link, so all tiles must come from
// one signed original and one edit. Tiles are verified in parallel.
func VerifyImage(img image.Image, proof ImageProof, vk VerifierKeys) error {
	var pk eddsa.PublicKey
	pk.Assign(1, vk.Original_PublicKey.Bytes())

	provDigest := image.FrVar(image.ProvHash(img.Provenance))
	link := image.FrVar(proof.Link)

	var errs [image.K]error
	jobs := make(chan uint64)
	var wg sync.WaitGroup
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				errs[i] = verifyTile(&img, &proof, &vk, pk, provDigest, link, i)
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
			return fmt.Errorf("tile %d: %w", i, err)
		}
	}
	return nil
}

func verifyTile(img *image.Image, proof *ImageProof, vk *VerifierKeys, pk eddsa.PublicKey,
	provDigest, link any, i uint64) error {

	if proof.Tiles[i] == nil {
		return fmt.Errorf("no proof")
	}

	// Public inputs only. The verifier hashes the tile itself.
	public := PhotoGnark{
		TileIndex:      i,
		Digest_out:     image.FrVar(image.TileHash(img.Tiles[i])),
		ProvDigest_out: provDigest,
		Link:           link,
		AdminPK:        pk,
	}

	publicWitness, err := frontend.NewWitness(&public, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	return groth16.Verify(proof.Tiles[i], vk.VerifyingKey, publicWitness)
}

// Verifies a Photograph.
func (photo Photograph) Verify() error {
	return VerifyImage(photo.Img, photo.Proof, photo.VerifyingKeys)
}
