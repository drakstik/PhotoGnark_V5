package photoproof

import (
	"crypto/rand"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/hash"
	"github.com/consensys/gnark-crypto/signature"
	ceddsa "github.com/consensys/gnark-crypto/signature/eddsa"
	"github.com/drakstik/PhotoGnark_V5/image"
)

type User struct {
	SecretKey signature.Signer
	PublicKey signature.PublicKey
}

func NewUser() User {
	// 1. Generate a secret & public key using ceddsa.
	secret_key, err := ceddsa.New(1, rand.Reader) // Generate a secret key for signing
	if err != nil {
		fmt.Println("func NewSecretKey(): Error while generating secret key using ceddsa...")
		fmt.Print(err.Error())
		return User{}
	}

	return User{
		SecretKey: secret_key,
		PublicKey: secret_key.Public(),
	}
}

// Out-of-circuit signing of a Merkle root (a field element) with the user's secret key.
func (user User) SignRoot(root fr.Element) ([]byte, error) {
	msg := root.Marshal()

	// EdDSA's internal hash. Must match the MiMC used in Verify_Signature.
	hFunc := hash.MIMC_BN254.New()

	signature, err := user.SecretKey.Sign(msg[:], hFunc)
	if err != nil {
		fmt.Println("Error while signing root: " + err.Error())
		return nil, err
	}
	return signature, nil
}

// Signs an image as a camera: signs the Merkle root of its tiles and provenance.
func (user User) Sign(img image.Image) ([]byte, error) {
	if err := img.CheckSize(); err != nil {
		return nil, err
	}
	return user.SignRoot(image.ImageTree(img).Root())
}
