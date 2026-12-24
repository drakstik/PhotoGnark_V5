package image

import (
	"fmt"
	"slices"
)

/* ------------------------------------------ Geometry -------------------------------------------------

An image is TX x TY tiles of N x N pixels. Each tile is proven separately with the
same small circuit, so proving keys and memory stay small whatever the image size.

The camera signs one Merkle root over all tile hashes plus the provenance hash.

The sizes (N, TX, TY) are set at build time in size_*.go:

	(no tag)          2 x 2 tiles of 16 px      fast tests (the tile hash still spans 2 blocks)
	-tags=photo1080   9 x 9 tiles of 128 px     1152 x 1152, for 1080 px photos
	-tags=gpu64       18 x 18 tiles of 64 px    same photo, for GPUs that fail on 128 px tiles
	-tags=photo12mp   32 x 24 tiles of 128 px   4096 x 3072, for 12-megapixel photos
------------------------------------------------------------------------------------------------------ */

const N2 uint64 = N * N // pixels per tile
const K uint64 = TX * TY
const W uint64 = TX * N // image width, in pixels
const H uint64 = TY * N // image height, in pixels

const P uint64 = 10 // number of provenance slots

/*
Merkle tree over the K tile hashes and 1 provenance hash, padded with zero leaves to 2^Depth.

	Depth 10 supports up to 1023 tiles: a 12-megapixel photo is 32 x 24 = 768 tiles of 128 px.
	Each extra level costs 2 hashes per tile proof (about 370 constraints).
*/
const Depth = 10
const NbLeaves uint64 = 1 << Depth
const ProvLeaf uint64 = K // index of the provenance leaf

// Compile-time guard: fails to compile if K + 1 leaves don't fit in the tree.
const _ uint64 = NbLeaves - (K + 1)

/* Transformation IDs. Provenance[id] holds the budget of transformation id. */
const (
	TrIdentity = 0 // no budget needed: identity changes nothing
	TrContrast = 1 // contrast/brightness adjustment
)

// Number of contrast adjustments a camera allows on a new image
const ContrastBudget = 3

/* A pixel */
type Pixel struct {
	RGB [3]uint8
}

/*
A tile: N x N pixels. Pixel (x, y) of the tile is at index y*N + x.

	A pixel's location is its index, which is fixed when the circuit is compiled.
*/
type Tile struct {
	Pxls [N2]Pixel
}

// Object representing an Image's transformation bound credit.
//
// As described in Section V-G, "Image provenance tracking":
//
//	To mitigate the risk of numerous small permissible transformations accumulating
//	into an overall change that is considered impermissible,
//	we can use a "provenance" metadata field in the image (the field should be hashed alongside pixels)
//	to bound transformations based on how many times they occurs or the size of the image.
type Provenance struct {
	// Transformation name for which this Provenance rule refers to (8 bits)
	Tr_Name uint8
	// Count or degrees or percentage of image size that is allowed to be transformed (16 bits).
	// Originally set by the Secure Camera.
	// The bit widths are what let all P slots pack into one field element for hashing.
	Tr_Bound uint16
}

/*
An image: K tiles (row-major: tile (tx, ty) is Tiles[ty*TX + tx]) and one provenance

	shared by the whole image. The verifier sees the provenance, i.e. how much of each
	budget has been used, but not the previous pixels or the edit's parameters.

	Tiles is a slice of length K, so copying an Image does NOT copy its pixels: use Clone
	before changing them. (As an array, a 12-megapixel photo overflowed the stack.)
*/
type Image struct {
	Tiles      []Tile
	Provenance [P]Provenance
}

// Returns an all-black image with an empty provenance.
func Blank() Image {
	return Image{Tiles: make([]Tile, K)}
}

// Returns a copy with its own pixels.
func (img Image) Clone() Image {
	img.Tiles = slices.Clone(img.Tiles)
	return img
}

// Reports an image that doesn't have exactly K tiles, e.g. one built by hand.
func (img Image) CheckSize() error {
	if uint64(len(img.Tiles)) != K {
		return fmt.Errorf("image has %d tiles, want %d", len(img.Tiles), K)
	}
	return nil
}

// Returns the pixel at image coordinates (x, y), with x < W and y < H.
func (img *Image) At(x, y uint64) *Pixel {
	tile := (y/N)*TX + x/N
	return &img.Tiles[tile].Pxls[(y%N)*N+x%N]
}
