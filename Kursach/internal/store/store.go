package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

type User struct {
	Login    string `json:"login"`
	Salt     string `json:"salt"`
	Password string `json:"password"`
}

type FileRecord struct {
	ID           string `json:"id"`
	Owner        string `json:"owner"`
	Name         string `json:"name"`
	Algorithm    string `json:"algorithm"`
	PlainSize    int64  `json:"plainSize"`
	StoredSize   int64  `json:"storedSize"`
	AbsolutePath string `json:"absolutePath"`
}

type Store struct {
	mu     sync.RWMutex
	dir    string
	users  map[string]User
	files  map[string]FileRecord
	tokens map[string]string
}

func New(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0755); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: abs, users: make(map[string]User), files: make(map[string]FileRecord), tokens: make(map[string]string)}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	if data, err := os.ReadFile(filepath.Join(s.dir, "users.json")); err == nil {
		if err := json.Unmarshal(data, &s.users); err != nil {
			return err
		}
	}
	if data, err := os.ReadFile(filepath.Join(s.dir, "files.json")); err == nil {
		if err := json.Unmarshal(data, &s.files); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) saveUsers() error {
	data, err := json.MarshalIndent(s.users, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir, "users.json"), data, 0600)
}

func (s *Store) saveFiles() error {
	data, err := json.MarshalIndent(s.files, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir, "files.json"), data, 0600)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hashPassword(password, saltHex string) (string, error) {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return "", err
	}
	digest := pbkdf2SHA256([]byte(password), salt, 120000, 32)
	return hex.EncodeToString(digest), nil
}

func pbkdf2SHA256(password, salt []byte, rounds, size int) []byte {
	out := make([]byte, size)
	written := 0
	for block := 1; written < size; block++ {
		u := make([]byte, len(salt)+4)
		copy(u, salt)
		u[len(salt)] = byte(block >> 24)
		u[len(salt)+1] = byte(block >> 16)
		u[len(salt)+2] = byte(block >> 8)
		u[len(salt)+3] = byte(block)
		t := hmacSHA256(password, u)
		f := append([]byte(nil), t...)
		for i := 2; i <= rounds; i++ {
			u = hmacSHA256(password, u)
			for j := range f {
				f[j] ^= u[j]
			}
		}
		n := copy(out[written:], f)
		written += n
	}
	return out
}

func hmacSHA256(key, data []byte) []byte {
	const blockSize = 64
	if len(key) > blockSize {
		sum := sha256.Sum256(key)
		key = sum[:]
	}
	padKey := make([]byte, blockSize)
	copy(padKey, key)
	inner := make([]byte, blockSize)
	outer := make([]byte, blockSize)
	for i := range padKey {
		inner[i] = padKey[i] ^ 0x36
		outer[i] = padKey[i] ^ 0x5c
	}
	innerHash := sha256.New()
	innerHash.Write(inner)
	innerHash.Write(data)
	outerHash := sha256.New()
	outerHash.Write(outer)
	outerHash.Write(innerHash.Sum(nil))
	return outerHash.Sum(nil)
}

func (s *Store) Register(login, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if login == "" || password == "" {
		return errors.New("login and password are required")
	}
	if _, exists := s.users[login]; exists {
		return errors.New("login already exists")
	}
	salt, err := randomHex(16)
	if err != nil {
		return err
	}
	passwordHash, err := hashPassword(password, salt)
	if err != nil {
		return err
	}
	s.users[login] = User{Login: login, Salt: salt, Password: passwordHash}
	return s.saveUsers()
}

func (s *Store) Authenticate(login, password string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.users[login]
	if !ok {
		return "", errors.New("invalid login or password")
	}
	passwordHash, err := hashPassword(password, user.Salt)
	if err != nil {
		return "", err
	}
	if passwordHash != user.Password {
		return "", errors.New("invalid login or password")
	}
	token, err := randomHex(32)
	if err != nil {
		return "", err
	}
	s.tokens[token] = login
	return token, nil
}

func (s *Store) LoginByToken(token string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	login, ok := s.tokens[token]
	return login, ok
}

func (s *Store) AddFile(owner, name, algorithm string, plainSize int64, cipherText []byte) (FileRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := randomHex(16)
	if err != nil {
		return FileRecord{}, err
	}
	ownerDir := filepath.Join(s.dir, "data", owner)
	if err := os.MkdirAll(ownerDir, 0755); err != nil {
		return FileRecord{}, err
	}
	path := filepath.Join(ownerDir, id+"_"+filepath.Base(name))
	if err := os.WriteFile(path, cipherText, 0600); err != nil {
		return FileRecord{}, err
	}
	abs, _ := filepath.Abs(path)
	record := FileRecord{ID: id, Owner: owner, Name: filepath.Base(name), Algorithm: algorithm, PlainSize: plainSize, StoredSize: int64(len(cipherText)), AbsolutePath: abs}
	s.files[id] = record
	if err := s.saveFiles(); err != nil {
		delete(s.files, id)
		return FileRecord{}, err
	}
	return record, nil
}

func (s *Store) ListFiles(owner string) []FileRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]FileRecord, 0)
	for _, record := range s.files {
		if record.Owner == owner {
			result = append(result, record)
		}
	}
	return result
}

func (s *Store) GetFile(owner, id string) (FileRecord, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.files[id]
	if !ok || record.Owner != owner {
		return FileRecord{}, nil, errors.New("file not found")
	}
	data, err := os.ReadFile(record.AbsolutePath)
	return record, data, err
}

func (s *Store) DeleteFile(owner, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.files[id]
	if !ok || record.Owner != owner {
		return errors.New("file not found")
	}
	if err := os.Remove(record.AbsolutePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.files, id)
	return s.saveFiles()
}
