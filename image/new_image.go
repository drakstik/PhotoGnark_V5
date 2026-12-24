package image

import (
	"crypto/rand"
	"errors"
	"fmt"
	stdimage "image"
	_ "image/jpeg" // register JPEG decoding
	_ "image/png"  // register PNG decoding
	"os"
)

// Sets the provenance a camera gives a new image.
func (img *Image) setCameraProvenance() {
	// Provenance[id] is the budget of transformation id; unused slots stay {0, 0}.
	img.Provenance[TrIdentity] = Provenance{Tr_Name: TrIdentity, Tr_Bound: 0}
	img.Provenance[TrContrast] = Provenance{Tr_Name: TrContrast, Tr_Bound: ContrastBudget}
}

// Returns a new W x H image.
// flags: "black", "white", "random"
func NewImage(flag string) (Image, error) {
	img := Blank()
	for t := range img.Tiles {
		for i := range img.Tiles[t].Pxls {
			var rgb [3]uint8
			switch flag {
			case "black":
			case "white":
				rgb = [3]uint8{255, 255, 255}
			case "random":
				if _, err := rand.Read(rgb[:]); err != nil {
					return Image{}, err
				}
			default:
				return Image{}, errors.New(`NewImage: flag must be "black", "white" or "random"`)
			}
			img.Tiles[t].Pxls[i].RGB = rgb
		}
	}
	img.setCameraProvenance()
	return img, nil
}

// Loads a PNG or JPEG file as a new camera image.
// The picture is placed at the top-left and padded with black up to W x H.
// Returns an error if it is larger than W x H.
func LoadImage(path string) (Image, error) {
	f, err := os.Open(path)
	if err != nil {
		return Image{}, err
	}
	defer f.Close()

	src, _, err := stdimage.Decode(f)
	if err != nil {
		return Image{}, err
	}

	b := src.Bounds()
	if uint64(b.Dx()) > W || uint64(b.Dy()) > H {
		return Image{}, fmt.Errorf("LoadImage: %dx%d is larger than %dx%d (set N, TX, TY in image.go)", b.Dx(), b.Dy(), W, H)
	}

	img := Blank() // black padding by default
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			r, g, bl, _ := src.At(b.Min.X+x, b.Min.Y+y).RGBA() // 16-bit channels
			img.At(uint64(x), uint64(y)).RGB = [3]uint8{uint8(r >> 8), uint8(g >> 8), uint8(bl >> 8)}
		}
	}
	img.setCameraProvenance()
	return img, nil
}
