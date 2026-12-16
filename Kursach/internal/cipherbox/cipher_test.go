package cipherbox

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	result, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCamelliaCertificationVector(t *testing.T) {
	key := mustHex(t, "0123456789abcdeffedcba9876543210")
	plain := mustHex(t, "0123456789abcdeffedcba9876543210")
	expected := mustHex(t, "67673138549669730857065648eabe43")
	c, err := NewCamellia(key)
	if err != nil {
		t.Fatal(err)
	}
	cipherText := make([]byte, 16)
	if err := c.EncryptBlock(cipherText, plain); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cipherText, expected) {
		t.Fatalf("Camellia vector: got %X, want %X", cipherText, expected)
	}
	decrypted := make([]byte, 16)
	if err := c.DecryptBlock(decrypted, cipherText); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("Camellia round trip: got %X, want %X", decrypted, plain)
	}
}

func TestLOKI97CertificationVector(t *testing.T) {
	key := mustHex(t, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	plain := mustHex(t, "000102030405060708090A0B0C0D0E0F")
	expected := mustHex(t, "75080E359F10FE640144B35C57128DAD")
	c, err := NewLoki97(key)
	if err != nil {
		t.Fatal(err)
	}
	cipherText := make([]byte, 16)
	if err := c.EncryptBlock(cipherText, plain); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cipherText, expected) {
		t.Fatalf("LOKI97 vector: got %X, want %X", cipherText, expected)
	}
	decrypted := make([]byte, 16)
	if err := c.DecryptBlock(decrypted, cipherText); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("LOKI97 round trip: got %X, want %X", decrypted, plain)
	}
}
