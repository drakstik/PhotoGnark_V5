//go:build !photo1080 && !gpu64 && !photo12mp

package image

const N uint64 = 16 // tile side, in pixels
const TX uint64 = 2 // tiles across
const TY uint64 = 2 // tiles down
