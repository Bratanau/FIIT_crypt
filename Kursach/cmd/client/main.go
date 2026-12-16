package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"fiitcrypt/kursach/internal/cipherbox"
)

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

type apiError struct {
	Error string `json:"error"`
}

func request(method, url, token string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func main() {
	baseURL := flag.String("server", "http://127.0.0.1:8080", "server URL")
	command := flag.String("command", "", "register|auth|list|upload|download|delete")
	login := flag.String("login", "", "user login")
	password := flag.String("password", "", "password")
	token := flag.String("token", "", "authorization token")
	fileName := flag.String("file", "", "local file path")
	fileID := flag.String("id", "", "server file ID")
	output := flag.String("output", "", "download output path")
	algorithm := flag.String("algorithm", "camellia", "camellia or loki97")
	keyHex := flag.String("key", "", "hexadecimal 128, 192, or 256-bit key")
	flag.Parse()

	if *command == "" {
		fmt.Println("Команды:")
		fmt.Println("  register -login ... -password ...")
		fmt.Println("  auth -login ... -password ...")
		fmt.Println("  list -token ...")
		fmt.Println("  upload -token ... -file ... -key ... -algorithm camellia|loki97")
		fmt.Println("  download -token ... -id ... -output ... -key ... -algorithm camellia|loki97")
		fmt.Println("  delete -token ... -id ...")
		return
	}

	switch *command {
	case "register":
		status, data, err := request(http.MethodPost, *baseURL+"/api/register", "", credentials{*login, *password})
		check(status, data, err)

	case "auth":
		status, data, err := request(http.MethodPost, *baseURL+"/api/auth", "", credentials{*login, *password})
		if status != 200 {
			check(status, data, err)
			return
		}
		var result map[string]string
		mustJSON(data, &result)
		fmt.Println(result["token"])

	case "list":
		status, data, err := request(http.MethodGet, *baseURL+"/api/files", *token, nil)
		check(status, data, err)
		var result map[string]json.RawMessage
		mustJSON(data, &result)
		fmt.Println(string(result["files"]))

	case "upload":
		plain, err := os.ReadFile(*fileName)
		checkErr(err)
		c, err := newCipher(*algorithm, *keyHex)
		checkErr(err)
		cipherText, err := cipherbox.EncryptECB(c, plain)
		checkErr(err)
		in := uploadRequest{filepath.Base(*fileName), *algorithm, int64(len(plain)), base64.StdEncoding.EncodeToString(cipherText)}
		status, data, err := request(http.MethodPost, *baseURL+"/api/files", *token, in)
		check(status, data, err)

	case "download":
		status, data, err := request(http.MethodGet, *baseURL+"/api/files/"+*fileID, *token, nil)
		check(status, data, err)
		var result struct {
			File struct {
				Algorithm string `json:"algorithm"`
			} `json:"file"`
			Ciphertext string `json:"ciphertext"`
		}

		mustJSON(data, &result)
		cipherText, err := base64.StdEncoding.DecodeString(result.Ciphertext)
		checkErr(err)
		algo := *algorithm
		if algo == "" {
			algo = result.File.Algorithm
		}

		c, err := newCipher(algo, *keyHex)
		checkErr(err)
		plain, err := cipherbox.DecryptECB(c, cipherText)
		checkErr(err)
		if *output == "" {
			checkErr(fmt.Errorf("output path is required"))
		}
		checkErr(os.WriteFile(*output, plain, 0600))

	case "delete":
		status, data, err := request(http.MethodDelete, *baseURL+"/api/files/"+*fileID, *token, nil)
		check(status, data, err)
		
	default:
		checkErr(fmt.Errorf("unknown command"))
	}
}

func newCipher(name, keyHex string) (cipherbox.BlockCipher, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, err
	}
	switch name {
	case "camellia":
		return cipherbox.NewCamellia(key)
	case "loki97":
		return cipherbox.NewLoki97(key)
	default:
		return nil, fmt.Errorf("unsupported algorithm")
	}
}

func check(status int, data []byte, err error) {
	checkErr(err)
	if status >= 200 && status < 300 {
		fmt.Println(string(data))
		return
	}
	var e apiError
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		checkErr(fmt.Errorf("HTTP %d: %s", status, e.Error))
	}
	checkErr(fmt.Errorf("HTTP %d: %s", status, string(data)))
}

func mustJSON(data []byte, target any) { checkErr(json.Unmarshal(data, target)) }
func checkErr(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
