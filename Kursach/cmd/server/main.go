package main

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"

	"fiitcrypt/kursach/internal/store"
)

//go:embed web/index.html
var webFiles embed.FS

type credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type uploadRequest struct {
	Name       string `json:"name"`
	Algorithm  string `json:"algorithm"`
	PlainSize  int64  `json:"plainSize"`
	Ciphertext string `json:"ciphertext"`
}

type app struct {
	store *store.Store
}

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	dataDir := flag.String("data", "./server-data", "server data directory")
	flag.Parse()
	db, err := store.New(*dataDir)
	if err != nil {
		log.Fatal(err)
	}
	a := &app{store: db}
	http.HandleFunc("/", a.web)
	http.HandleFunc("/api/register", a.register)
	http.HandleFunc("/api/auth", a.auth)
	http.HandleFunc("/api/files", a.files)
	http.HandleFunc("/api/files/", a.file)
	log.Printf("Crypto course server listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (a *app) web(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "page not found"})
		return
	}
	content, err := webFiles.ReadFile("web/index.html")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (a *app) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	var in credentials
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := a.store.Register(in.Login, in.Password); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "registered"})
}

func (a *app) auth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	var in credentials
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	token, err := a.store.Authenticate(in.Login, in.Password)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func bearer(r *http.Request) string {
	value := r.Header.Get("Authorization")
	if strings.HasPrefix(value, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(value, "Bearer "))
	}
	return ""
}

func (a *app) owner(r *http.Request) (string, bool) {
	login, ok := a.store.LoginByToken(bearer(r))
	return login, ok
}

func (a *app) files(w http.ResponseWriter, r *http.Request) {
	owner, ok := a.owner(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"files": a.store.ListFiles(owner)})
	case http.MethodPost:
		var in uploadRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		if in.Name == "" || in.PlainSize < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid file metadata"})
			return
		}
		if in.Algorithm != "camellia" && in.Algorithm != "loki97" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported algorithm"})
			return
		}
		cipherText, err := base64.StdEncoding.DecodeString(in.Ciphertext)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ciphertext"})
			return
		}
		record, err := a.store.AddFile(owner, in.Name, in.Algorithm, in.PlainSize, cipherText)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, record)
	default:
		methodNotAllowed(w)
	}
}

func (a *app) file(w http.ResponseWriter, r *http.Request) {
	owner, ok := a.owner(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/files/")
	if id == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		record, data, err := a.store.GetFile(owner, id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"file": record, "ciphertext": base64.StdEncoding.EncodeToString(data)})
	case http.MethodDelete:
		if err := a.store.DeleteFile(owner, id); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "file not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		methodNotAllowed(w)
	}
}

func methodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}
