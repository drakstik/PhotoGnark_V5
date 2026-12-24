package image

import (
	"math/big"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	out_poseidon2 "github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/poseidon2"
	perm_poseidon2 "github.com/consensys/gnark/std/permutation/poseidon2"
	"github.com/consensys/gnark/std/rangecheck"
)

/* ------------------------------------------- Hashing ------------------------------------------------

Hash: Poseidon2 over BN254 field elements, computed identically in circuit (Fr_*)
and out of circuit. Two forms, both with Gnark's own BN254 parameters:

	wide sponge   tiles only. State of 16 elements, absorbs 15 at a time (150 pixels).
	              In the circuit it costs about 5x less per pixel than the narrow hash.
	narrow hash   everything else (2 elements in, 1 out; Merkle-Damgard).

Tile hash:        wide sponge over the packed pixels, 10 pixels of 24 bits per element
Provenance hash:  H(TagProv, packed provenance)      10 slots of 24 bits in one element
Merkle node:      H(left, right)
Merkle root:      over K tile hashes, the provenance hash at leaf ProvLeaf, zero padding.
                  This root is what the camera signs.

The sponge starts from (tag, number of elements) in its capacity element, which inputs
never touch directly. All tiles have the same length, so no padding is needed. One
capacity element of 254 bits gives about 127-bit collision resistance.

Packing is injective only if every packed value fits its width (channels 8 bits,
names 8 bits, bounds 16 bits). Out of circuit, Go's uint8/uint16 types guarantee it.
In circuit, all provenances are range-checked here. Tiles are not: each transformation
must make sure that input and output tiles are made of 8-bit channels, see
Fr_Transformation in the photoproof package.
------------------------------------------------------------------------------------------------------ */

const PxlPerElem uint64 = 10                                 // pixels per field element
const NbPxlElems uint64 = (N2 + PxlPerElem - 1) / PxlPerElem // field elements per tile

const (
	TagTile = 1
	TagProv = 2
	TagLink = 3 // used by photoproof for the per-edit link value
)

// Tile sponge: Poseidon2 with 16 state elements, 8 full and 57 partial rounds
// (the parameters Gnark ships for this width).
const (
	spongeWidth         = 16
	spongeRate          = spongeWidth - 1
	spongeFullRounds    = 8
	spongePartialRounds = 57
)

// First value of the capacity element: domain tag and input length.
const spongeStart uint64 = TagTile | NbPxlElems<<8

// Compile-time guard: P slots of 24 bits must fit in 240 bits (fails to compile if P > 10).
const _ uint = 240 - 24*uint(P)

/* ----------------------------------------- Out-of-circuit ------------------------------------------ */

// Poseidon2 hash of a list of field elements.
func Hash(elems ...fr.Element) fr.Element {
	h := out_poseidon2.NewMerkleDamgardHasher()
	for _, e := range elems {
		b := e.Marshal() // canonical 32-byte encoding, always < modulus
		h.Write(b)
	}
	var out fr.Element
	out.SetBytes(h.Sum(nil))
	return out
}

func pixelValue(px Pixel) uint64 {
	return uint64(px.RGB[0])<<16 | uint64(px.RGB[1])<<8 | uint64(px.RGB[2])
}

func provenanceValue(p Provenance) uint64 {
	return uint64(p.Tr_Name) | uint64(p.Tr_Bound)<<8
}

// Packs up to 10 values of 24 bits into one field element (value j at bit offset 24*j).
func pack24(values []uint64) fr.Element {
	acc := new(big.Int)
	for j, v := range values {
		acc.Or(acc, new(big.Int).Lsh(new(big.Int).SetUint64(v), uint(24*j)))
	}
	var fe fr.Element
	fe.SetBigInt(acc) // acc < 2^240, no reduction mod r
	return fe
}

// The tile's pixels as field elements, 10 per element.
func PackTile(t Tile) []fr.Element {
	elems := make([]fr.Element, 0, NbPxlElems)
	for e := uint64(0); e < NbPxlElems; e++ {
		values := make([]uint64, 0, PxlPerElem)
		for i := e * PxlPerElem; i < (e+1)*PxlPerElem && i < N2; i++ {
			values = append(values, pixelValue(t.Pxls[i]))
		}
		elems = append(elems, pack24(values))
	}
	return elems
}

// All provenance slots as one field element.
func PackProvenance(p [P]Provenance) fr.Element {
	values := make([]uint64, 0, P)
	for _, slot := range p {
		values = append(values, provenanceValue(slot))
	}
	return pack24(values)
}

// Safe for concurrent use: holds only constants.
var spongePerm = sync.OnceValue(func() *out_poseidon2.Permutation {
	return out_poseidon2.NewPermutation(spongeWidth, spongeFullRounds, spongePartialRounds)
})

// Wide-sponge hash of a tile.
func TileHash(t Tile) fr.Element {
	var state [spongeWidth]fr.Element
	state[spongeRate] = fr.NewElement(spongeStart)
	elems := PackTile(t)
	for i := 0; i < len(elems); i += spongeRate {
		for j := 0; j < spongeRate && i+j < len(elems); j++ {
			state[j].Add(&state[j], &elems[i+j])
		}
		if err := spongePerm().Permutation(state[:]); err != nil {
			panic(err) // only fails for a wrong state size
		}
	}
	return state[0]
}

func ProvHash(p [P]Provenance) fr.Element {
	return Hash(fr.NewElement(TagProv), PackProvenance(p))
}

// Leaves of an image's Merkle tree: tile hashes, then the provenance hash, then zeros.
func Leaves(img Image) [NbLeaves]fr.Element {
	var leaves [NbLeaves]fr.Element
	var wg sync.WaitGroup
	cpus := uint64(runtime.NumCPU())
	for w := uint64(0); w < cpus; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < K; i += cpus {
				leaves[i] = TileHash(img.Tiles[i])
			}
		}()
	}
	wg.Wait()
	leaves[ProvLeaf] = ProvHash(img.Provenance)
	return leaves
}

// A full Merkle tree. levels[0] = leaves, levels[Depth] = [root].
type Tree struct {
	levels [Depth + 1][]fr.Element
}

func NewTree(leaves [NbLeaves]fr.Element) Tree {
	var t Tree
	t.levels[0] = leaves[:]
	for d := 1; d <= Depth; d++ {
		below := t.levels[d-1]
		level := make([]fr.Element, len(below)/2)
		for j := range level {
			level[j] = Hash(below[2*j], below[2*j+1])
		}
		t.levels[d] = level
	}
	return t
}

// Merkle tree of an image.
func ImageTree(img Image) Tree {
	return NewTree(Leaves(img))
}

func (t Tree) Root() fr.Element {
	return t.levels[Depth][0]
}

// Sibling hashes from leaf idx up to the root.
func (t Tree) Path(idx uint64) [Depth]fr.Element {
	var path [Depth]fr.Element
	for d := 0; d < Depth; d++ {
		path[d] = t.levels[d][idx^1]
		idx >>= 1
	}
	return path
}

/* ------------------------------------------- In-circuit -------------------------------------------- */

// Poseidon2 hash of a list of variables. Equal to Hash() of the same values.
func Fr_Hash(api frontend.API, elems ...frontend.Variable) frontend.Variable {
	h, err := poseidon2.New(api) // Merkle-Damgard, default parameters (gnark >= v0.15)
	if err != nil {
		panic(err) // only fails for unsupported curves; BN254 is supported
	}
	h.Write(elems...)
	return h.Sum()
}

// All channels of a tile, pixel-major: R0, G0, B0, R1, ...
func Fr_TileChannels(t *Fr_Tile) []frontend.Variable {
	ch := make([]frontend.Variable, 0, 3*N2)
	for i := uint64(0); i < N2; i++ {
		ch = append(ch, t.Pxls[i].RGB[0], t.Pxls[i].RGB[1], t.Pxls[i].RGB[2])
	}
	return ch
}

// Packs 3*N2 channels (pixel-major) into NbPxlElems field elements, exactly like
// PackTile. Linear: costs no constraints. Injective only for 8-bit channels.
func Fr_PackChannels(api frontend.API, channels []frontend.Variable) []frontend.Variable {
	elems := make([]frontend.Variable, 0, NbPxlElems)
	for e := uint64(0); e < NbPxlElems; e++ {
		var acc frontend.Variable = 0
		for j := uint64(0); j < PxlPerElem; j++ {
			i := e*PxlPerElem + j
			if i >= N2 {
				break
			}
			r, g, b := channels[3*i], channels[3*i+1], channels[3*i+2]
			// px = R*2^16 + G*2^8 + B, placed at bit offset 24*j
			px := api.Add(api.Mul(r, 1<<16), api.Mul(g, 1<<8), b)
			acc = api.Add(acc, api.Mul(px, new(big.Int).Lsh(big.NewInt(1), uint(24*j))))
		}
		elems = append(elems, acc)
	}
	return elems
}

// Packs all provenance slots into one field element, exactly like PackProvenance. Linear.
func Fr_PackProvenance(api frontend.API, p *[P]Fr_Provenance) frontend.Variable {
	var acc frontend.Variable = 0
	for k := uint64(0); k < P; k++ {
		// slot = name + bound*2^8, placed at bit offset 24*k
		slot := api.Add(p[k].Tr_Name, api.Mul(p[k].Tr_Bound, 1<<8))
		acc = api.Add(acc, api.Mul(slot, new(big.Int).Lsh(big.NewInt(1), uint(24*k))))
	}
	return acc
}

// The tile's pixels as field elements, exactly like PackTile. Costs no constraints.
// Does NOT check that channels are 8 bits: see Fr_Transformation.
func Fr_PackTile(api frontend.API, t *Fr_Tile) []frontend.Variable {
	return Fr_PackChannels(api, Fr_TileChannels(t))
}

// Hash of a packed tile (NbPxlElems elements). Equal to TileHash of the same tile.
func Fr_TileHash(api frontend.API, packed []frontend.Variable) frontend.Variable {
	perm, err := perm_poseidon2.NewPoseidon2FromParameters(api, spongeWidth, spongeFullRounds, spongePartialRounds)
	if err != nil {
		panic(err) // only fails for unsupported curves; BN254 is supported
	}
	state := make([]frontend.Variable, spongeWidth)
	for j := range state {
		state[j] = 0
	}
	state[spongeRate] = spongeStart
	for i := 0; i < len(packed); i += spongeRate {
		for j := 0; j < spongeRate && i+j < len(packed); j++ {
			state[j] = api.Add(state[j], packed[i+j])
		}
		if err := perm.Permutation(state); err != nil {
			panic(err)
		}
	}
	return state[0]
}

// Hash of a provenance. Always asserts names are 8 bits and bounds 16 bits.
func Fr_ProvHash(api frontend.API, p *[P]Fr_Provenance) frontend.Variable {
	rc := rangecheck.New(api)
	for k := uint64(0); k < P; k++ {
		rc.Check(p[k].Tr_Name, 8)
		rc.Check(p[k].Tr_Bound, 16)
	}
	return Fr_Hash(api, TagProv, Fr_PackProvenance(api, p))
}

// Merkle root from a leaf at a variable index (e.g. a public input) and its path.
// api.Select only picks values here; it asserts nothing, so both branches are safe.
func Fr_MerkleRoot(api frontend.API, leaf, index frontend.Variable, path [Depth]frontend.Variable) frontend.Variable {
	bits := api.ToBinary(index, Depth) // also asserts index < 2^Depth
	cur := leaf
	for d := 0; d < Depth; d++ {
		left := api.Select(bits[d], path[d], cur)
		right := api.Select(bits[d], cur, path[d])
		cur = Fr_Hash(api, left, right)
	}
	return cur
}

// Merkle root from a leaf at a fixed index known when the circuit is compiled.
func Fr_MerkleRootAt(api frontend.API, leaf frontend.Variable, index uint64, path [Depth]frontend.Variable) frontend.Variable {
	cur := leaf
	for d := 0; d < Depth; d++ {
		if (index>>d)&1 == 1 {
			cur = Fr_Hash(api, path[d], cur)
		} else {
			cur = Fr_Hash(api, cur, path[d])
		}
	}
	return cur
}
