package cipherbox

import (
	"errors"
)

var (
	ErrInvalidKeySize = errors.New("invalid key size")
	ErrInvalidBlock   = errors.New("input length must be a multiple of the block size")
)

type BlockCipher interface {
	BlockSize() int
	EncryptBlock(dst, src []byte) error
	DecryptBlock(dst, src []byte) error
}

func EncryptECB(c BlockCipher, plain []byte) ([]byte, error) {
	padding := c.BlockSize() - len(plain)%c.BlockSize()
	padded := make([]byte, len(plain)+padding)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += c.BlockSize() {
		if err := c.EncryptBlock(out[i:i+c.BlockSize()], padded[i:i+c.BlockSize()]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func DecryptECB(c BlockCipher, cipherText []byte) ([]byte, error) {
	if len(cipherText) == 0 || len(cipherText)%c.BlockSize() != 0 {
		return nil, ErrInvalidBlock
	}
	padded := make([]byte, len(cipherText))
	for i := 0; i < len(cipherText); i += c.BlockSize() {
		if err := c.DecryptBlock(padded[i:i+c.BlockSize()], cipherText[i:i+c.BlockSize()]); err != nil {
			return nil, err
		}
	}
	padding := int(padded[len(padded)-1])
	if padding < 1 || padding > c.BlockSize() || padding > len(padded) {
		return nil, errors.New("invalid padding")
	}
	for _, value := range padded[len(padded)-padding:] {
		if int(value) != padding {
			return nil, errors.New("invalid padding")
		}
	}
	return padded[:len(padded)-padding], nil
}

func DecodeAlgorithm(name string) (string, error) {
	switch name {
	case "camellia", "loki97":
		return name, nil
	default:
		return "", errors.New("unsupported cipher algorithm")
	}
}
