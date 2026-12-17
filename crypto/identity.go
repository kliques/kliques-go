package crypto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"

	"github.com/kliques/kliques-go/client"
)

type PrivateIdentity struct {
	CallerKeyID           string `json:"caller_key_id"`
	AuthenticationPrivate string `json:"authentication_private"`
	AuthenticationPublic  string `json:"authentication_public"`
	Name                  string `json:"name"`
	Description           string `json:"description"`
	SigningPublic         string `json:"signing_public"`
	SigningPrivate        string `json:"signing_private"`
	SigningKeyID          string `json:"signing_key_id"`
	CallerKind            string `json:"caller_kind"`
}

func (i PrivateIdentity) PublicIdentity() client.CallerIdentity {
	return client.CallerIdentity{CallerKeyID: i.CallerKeyID, AuthenticationPublic: i.AuthenticationPublic, Name: i.Name, Description: i.Description, CallerKind: i.CallerKind}
}
func GenerateIdentity(name, description string) (PrivateIdentity, error) {
	if name == "" || description == "" {
		return PrivateIdentity{}, errors.New("name and description are required")
	}
	x, err := GenerateX25519()
	if err != nil {
		return PrivateIdentity{}, err
	}
	defer zeroBytes(x.Private)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return PrivateIdentity{}, err
	}
	defer zeroBytes(priv)
	authPublic := Encode(x.Public)
	callerKey, err := KeyID(authPublic)
	if err != nil {
		return PrivateIdentity{}, err
	}
	signingPublic := Encode(pub)
	signingID, err := HashJSON(map[string]any{"crv": "Ed25519", "kty": "OKP", "x": signingPublic})
	if err != nil {
		return PrivateIdentity{}, err
	}
	return PrivateIdentity{callerKey, Encode(x.Private), authPublic, name, description, signingPublic, Encode(priv.Seed()), signingID, "sdk"}, nil
}
func ValidatePrivateIdentity(identity PrivateIdentity) error {
	authPrivate, err := Decode(identity.AuthenticationPrivate, 32)
	if err != nil {
		return errors.New("invalid authentication private key encoding")
	}
	defer zeroBytes(authPrivate)
	authPublic, err := Decode(identity.AuthenticationPublic, 32)
	if err != nil {
		return errors.New("invalid authentication public key encoding")
	}
	key, err := unmarshalXPrivate(authPrivate)
	if err != nil {
		return errors.New("invalid X25519 authentication private key")
	}
	derived, err := key.Public().MarshalBinary()
	if err != nil || !bytes.Equal(derived, authPublic) {
		return errors.New("authentication public and private keys do not match")
	}
	callerKeyID, err := KeyID(identity.AuthenticationPublic)
	if err != nil || callerKeyID != identity.CallerKeyID {
		return errors.New("caller key ID does not match authentication public key")
	}
	signingSeed, err := Decode(identity.SigningPrivate, 32)
	if err != nil {
		return errors.New("invalid Ed25519 signing private key encoding")
	}
	defer zeroBytes(signingSeed)
	signingPublic, err := Decode(identity.SigningPublic, 32)
	if err != nil {
		return errors.New("invalid Ed25519 signing public key encoding")
	}
	derivedSigning := ed25519.NewKeyFromSeed(signingSeed).Public().(ed25519.PublicKey)
	if !bytes.Equal(derivedSigning, signingPublic) {
		return errors.New("signing public and private keys do not match")
	}
	signingKeyID, err := HashJSON(map[string]any{"crv": "Ed25519", "kty": "OKP", "x": identity.SigningPublic})
	if err != nil || signingKeyID != identity.SigningKeyID {
		return errors.New("signing key ID does not match signing public key")
	}
	return nil
}

func (i PrivateIdentity) SignProofMessage(ctx context.Context, message string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return SignProof(i, message)
}

func SignProof(identity PrivateIdentity, message string) (string, error) {
	if err := ValidatePrivateIdentity(identity); err != nil {
		return "", err
	}
	seed, err := Decode(identity.SigningPrivate, 32)
	if err != nil {
		return "", err
	}
	defer zeroBytes(seed)
	return Encode(ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(message))), nil
}
