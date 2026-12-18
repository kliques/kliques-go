package crypto

import (
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

var hpkeSuite = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
var hpkeInfo, _ = CanonicalJSON("kliques-conversation-slice-hpke-v1")

type X25519Identity struct{ Private, Public []byte }

func GenerateX25519() (X25519Identity, error) {
	pk, sk, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		return X25519Identity{}, err
	}
	pub, err := pk.MarshalBinary()
	if err != nil {
		return X25519Identity{}, err
	}
	priv, err := sk.MarshalBinary()
	if err != nil {
		return X25519Identity{}, err
	}
	return X25519Identity{append([]byte(nil), priv...), append([]byte(nil), pub...)}, nil
}
func unmarshalXPrivate(b []byte) (kem.PrivateKey, error) {
	return hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(b)
}
func unmarshalXPublic(b []byte) (kem.PublicKey, error) {
	return hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPublicKey(b)
}
func HPKESeal(recipientPublic, senderPrivate, plaintext, aad []byte) (enc, ciphertext []byte, err error) {
	return hpkeSealInfo(recipientPublic, senderPrivate, plaintext, hpkeInfo, aad)
}
func hpkeSealInfo(recipientPublic, senderPrivate, plaintext, info, aad []byte) (enc, ciphertext []byte, err error) {
	if len(recipientPublic) != 32 || len(senderPrivate) != 32 {
		return nil, nil, errors.New("invalid X25519 key length")
	}
	pk, err := unmarshalXPublic(recipientPublic)
	if err != nil {
		return nil, nil, err
	}
	sk, err := unmarshalXPrivate(senderPrivate)
	if err != nil {
		return nil, nil, err
	}
	sender, err := hpkeSuite.NewSender(pk, info)
	if err != nil {
		return nil, nil, err
	}
	enc, sealer, err := sender.SetupAuth(rand.Reader, sk)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err = sealer.Seal(plaintext, aad)
	return
}
func HPKEOpen(recipientPrivate, senderPublic, enc, ciphertext, aad []byte) ([]byte, error) {
	return hpkeOpenInfo(recipientPrivate, senderPublic, enc, ciphertext, hpkeInfo, aad)
}
func hpkeOpenInfo(recipientPrivate, senderPublic, enc, ciphertext, info, aad []byte) ([]byte, error) {
	if len(recipientPrivate) != 32 || len(senderPublic) != 32 {
		return nil, errors.New("invalid X25519 key length")
	}
	sk, err := unmarshalXPrivate(recipientPrivate)
	if err != nil {
		return nil, err
	}
	pk, err := unmarshalXPublic(senderPublic)
	if err != nil {
		return nil, err
	}
	receiver, err := hpkeSuite.NewReceiver(sk, info)
	if err != nil {
		return nil, err
	}
	opener, err := receiver.SetupAuth(enc, pk)
	if err != nil {
		return nil, err
	}
	return opener.Open(ciphertext, aad)
}
