package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"fiitcrypt/kursach/internal/cipherbox"
	"fiitcrypt/kursach/internal/store"
)

func TestFileAPIStoresCiphertextAsIs(t *testing.T) {
	db, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Register("alice", "password"); err != nil {
		t.Fatal(err)
	}
	token, err := db.Authenticate("alice", "password")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{store: db}

	plain := []byte("encrypted on the client side")
	key, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	c, err := cipherbox.NewCamellia(key)
	if err != nil {
		t.Fatal(err)
	}
	cipherText, err := cipherbox.EncryptECB(c, plain)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(uploadRequest{
		Name:       "sample.txt",
		Algorithm:  "camellia",
		PlainSize:  int64(len(plain)),
		Ciphertext: base64.StdEncoding.EncodeToString(cipherText),
	})
	upload := httptest.NewRequest(http.MethodPost, "/api/files", bytes.NewReader(body))
	upload.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	a.files(rec, upload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d, want 201: %s", rec.Code, rec.Body)
	}
	var record store.FileRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &record); err != nil {
		t.Fatal(err)
	}

	// сервер должен хранить ровно то, что прислал клиент (шифртекст)
	_, stored, err := db.GetFile("alice", record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, cipherText) {
		t.Fatal("stored bytes differ from client ciphertext")
	}

	// GET возвращает тот же шифртекст (сервер не расшифровывает)
	get := httptest.NewRequest(http.MethodGet, "/api/files/"+record.ID, nil)
	get.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	a.file(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get status = %d, want 200", getRec.Code)
	}
	var resp struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(resp.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, cipherText) {
		t.Fatal("GET did not return the same ciphertext")
	}
}