package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"fiitcrypt/kursach/internal/cipherbox"
)

const serverURL = "http://127.0.0.1:8080"

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("12")).Padding(0, 1)
	subtitleStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	focusedStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("205")).Bold(true)
	blurredStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	selectedStyle = lipgloss.NewStyle().Background(lipgloss.Color("12")).Foreground(lipgloss.Color("15"))
	errorStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Bold(true)
	okStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	buttonStyle   = lipgloss.NewStyle().Padding(0, 2).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("240"))
	buttonActive  = lipgloss.NewStyle().Padding(0, 2).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("205")).Foreground(lipgloss.Color("205")).Bold(true)
	helpStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("241")).Italic(true)
	boxStyle      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("240")).Padding(1, 2)
)

type state int

const (
	stateAuth state = iota
	stateVault
	stateUpload
	stateDownload
)

type FileRecord struct {
	ID           string `json:"id"`
	Owner        string `json:"owner"`
	Name         string `json:"name"`
	Algorithm    string `json:"algorithm"`
	PlainSize    int64  `json:"plainSize"`
	StoredSize   int64  `json:"storedSize"`
	AbsolutePath string `json:"absolutePath"`
}

type apiMsg struct {
	kind   string
	status int
	body   []byte
	err    error
}

type model struct {
	state state

	loading bool
	spinner spinner.Model
	err     string
	status  string

	loginInput    textinput.Model
	passwordInput textinput.Model
	authFocus     int

	token string
	user  string

	files  []FileRecord
	cursor int

	uploadPath  textinput.Model
	uploadKey   textinput.Model
	uploadAlgo  int
	uploadFocus int

	downloadIdx   int
	downloadKey   textinput.Model
	downloadOut   textinput.Model
	downloadFocus int
}

func initialModel() model {
	m := model{
		state:   stateAuth,
		spinner: spinner.New(spinner.WithSpinner(spinner.Dot)),
	}

	m.loginInput = textinput.New()
	m.loginInput.Placeholder = "логин"
	m.loginInput.CharLimit = 64
	m.loginInput.Width = 40
	m.loginInput.Focus()

	m.passwordInput = textinput.New()
	m.passwordInput.Placeholder = "пароль"
	m.passwordInput.EchoMode = textinput.EchoPassword
	m.passwordInput.CharLimit = 128
	m.passwordInput.Width = 40

	m.uploadPath = textinput.New()
	m.uploadPath.Placeholder = "/абсолютный/путь/к/файлу"
	m.uploadPath.CharLimit = 512
	m.uploadPath.Width = 60

	m.uploadKey = textinput.New()
	m.uploadKey.Placeholder = "hex ключ (32 или 64 символа)"
	m.uploadKey.CharLimit = 128
	m.uploadKey.Width = 60

	m.downloadKey = textinput.New()
	m.downloadKey.Placeholder = "hex ключ"
	m.downloadKey.CharLimit = 128
	m.downloadKey.Width = 60

	m.downloadOut = textinput.New()
	m.downloadOut.Placeholder = "/куда/сохранить"
	m.downloadOut.CharLimit = 512
	m.downloadOut.Width = 60

	return m
}

func (m model) Init() tea.Cmd {
	return tea.Batch(textinput.Blink, m.spinner.Tick)
}

func apiCall(method, path, token string, body any, kind string) tea.Cmd {
	return func() tea.Msg {
		var reader io.Reader
		if body != nil {
			data, err := json.Marshal(body)
			if err != nil {
				return apiMsg{kind: kind, err: err}
			}
			reader = bytes.NewReader(data)
		}
		req, err := http.NewRequest(method, serverURL+path, reader)
		if err != nil {
			return apiMsg{kind: kind, err: err}
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return apiMsg{kind: kind, err: err}
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		return apiMsg{kind: kind, status: resp.StatusCode, body: data, err: err}
	}
}

func errorFromResponse(status int, body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return fmt.Sprintf("HTTP %d: %s", status, e.Error)
	}
	return fmt.Sprintf("HTTP %d: %s", status, string(body))
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
	case spinner.TickMsg:
		if !m.loading {
			return m, nil
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	case apiMsg:
		return m.handleAPI(msg)
	}

	switch m.state {
	case stateAuth:
		return m.updateAuth(msg)
	case stateVault:
		return m.updateVault(msg)
	case stateUpload:
		return m.updateUpload(msg)
	case stateDownload:
		return m.updateDownload(msg)
	}
	return m, nil
}

func (m model) handleAPI(msg apiMsg) (tea.Model, tea.Cmd) {
	m.loading = false
	if msg.err != nil {
		m.err = msg.err.Error()
		return m, nil
	}
	if msg.status >= 300 {
		m.err = errorFromResponse(msg.status, msg.body)
		return m, nil
	}
	m.err = ""

	switch msg.kind {
	case "register":
		m.status = "Пользователь зарегистрирован. Войдите."
	case "auth":
		var r struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(msg.body, &r); err != nil {
			m.err = err.Error()
			return m, nil
		}
		m.token = r.Token
		m.user = m.loginInput.Value()
		m.passwordInput.SetValue("")
		m.status = ""
		m.state = stateVault
		m.loading = true
		return m, tea.Batch(apiCall("GET", "/api/files", m.token, nil, "list"), m.spinner.Tick)
	case "list":
		var r struct {
			Files []FileRecord `json:"files"`
		}
		if err := json.Unmarshal(msg.body, &r); err != nil {
			m.err = err.Error()
			return m, nil
		}
		m.files = r.Files
		if m.cursor >= len(m.files) {
			m.cursor = len(m.files) - 1
			if m.cursor < 0 {
				m.cursor = 0
			}
		}
		m.status = fmt.Sprintf("Файлов: %d", len(m.files))
	case "upload":
		m.status = "Файл зашифрован и загружен"
		m.uploadPath.SetValue("")
		m.uploadKey.SetValue("")
		m.state = stateVault
		m.loading = true
		return m, tea.Batch(apiCall("GET", "/api/files", m.token, nil, "list"), m.spinner.Tick)
	case "delete":
		m.status = "Файл удалён"
		m.loading = true
		return m, tea.Batch(apiCall("GET", "/api/files", m.token, nil, "list"), m.spinner.Tick)
	case "download":
		m.handleDownload(msg.body)
	}
	return m, nil
}

func (m *model) handleDownload(body []byte) {
	var r struct {
		File       FileRecord `json:"file"`
		Ciphertext string     `json:"ciphertext"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		m.err = err.Error()
		return
	}
	cipherText, err := base64.StdEncoding.DecodeString(r.Ciphertext)
	if err != nil {
		m.err = err.Error()
		return
	}
	key, err := hex.DecodeString(m.downloadKey.Value())
	if err != nil {
		m.err = "Неверный hex ключ: " + err.Error()
		return
	}
	c, err := newCipher(r.File.Algorithm, key)
	if err != nil {
		m.err = err.Error()
		return
	}
	plain, err := cipherbox.DecryptECB(c, cipherText)
	if err != nil {
		m.err = "Ошибка расшифрования: " + err.Error()
		return
	}
	outPath := m.downloadOut.Value()
	if outPath == "" {
		outPath = r.File.Name
	}
	if err := os.WriteFile(outPath, plain, 0600); err != nil {
		m.err = err.Error()
		return
	}
	m.status = "Файл расшифрован и сохранён: " + outPath
	m.downloadKey.SetValue("")
	m.downloadOut.SetValue("")
	m.state = stateVault
}

func newCipher(name string, key []byte) (cipherbox.BlockCipher, error) {
	switch name {
	case "camellia":
		return cipherbox.NewCamellia(key)
	case "loki97":
		return cipherbox.NewLoki97(key)
	default:
		return nil, errors.New("неизвестный алгоритм")
	}
}

func generateKeyHex(algorithm string) (string, error) {
	size := 16
	if algorithm == "loki97" {
		size = 32
	}
	b := make([]byte, size)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(b), nil
}

func (m model) updateAuth(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.loading {
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "tab":
			m.authFocus = (m.authFocus + 1) % 4
			return m.setAuthFocus()
		case "shift+tab":
			m.authFocus = (m.authFocus + 3) % 4
			return m.setAuthFocus()
		case "enter":
			switch m.authFocus {
			case 0, 1:
				m.authFocus = (m.authFocus + 1) % 4
				return m.setAuthFocus()
			case 2:
				return m.doAuth()
			case 3:
				return m.doRegister()
			}
			return m, nil
		}
	}
	var cmd tea.Cmd
	if m.authFocus == 0 {
		m.loginInput, cmd = m.loginInput.Update(msg)
	} else if m.authFocus == 1 {
		m.passwordInput, cmd = m.passwordInput.Update(msg)
	}
	return m, cmd
}

func (m model) setAuthFocus() (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	if m.authFocus == 0 {
		cmds = append(cmds, m.loginInput.Focus())
	} else {
		m.loginInput.Blur()
	}
	if m.authFocus == 1 {
		cmds = append(cmds, m.passwordInput.Focus())
	} else {
		m.passwordInput.Blur()
	}
	return m, tea.Batch(cmds...)
}

func (m model) doAuth() (tea.Model, tea.Cmd) {
	if m.loginInput.Value() == "" || m.passwordInput.Value() == "" {
		m.err = "Введите логин и пароль"
		return m, nil
	}
	m.loading = true
	m.err = ""
	body := map[string]string{"login": m.loginInput.Value(), "password": m.passwordInput.Value()}
	return m, tea.Batch(apiCall("POST", "/api/auth", "", body, "auth"), m.spinner.Tick)
}

func (m model) doRegister() (tea.Model, tea.Cmd) {
	if m.loginInput.Value() == "" || m.passwordInput.Value() == "" {
		m.err = "Введите логин и пароль"
		return m, nil
	}
	m.loading = true
	m.err = ""
	body := map[string]string{"login": m.loginInput.Value(), "password": m.passwordInput.Value()}
	return m, tea.Batch(apiCall("POST", "/api/register", "", body, "register"), m.spinner.Tick)
}

func (m model) updateVault(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.loading {
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "q":
			return m, tea.Quit
		case "r":
			m.loading = true
			return m, tea.Batch(apiCall("GET", "/api/files", m.token, nil, "list"), m.spinner.Tick)
		case "l":
			m.token = ""
			m.user = ""
			m.files = nil
			m.cursor = 0
			m.state = stateAuth
			m.loginInput.SetValue("")
			m.passwordInput.SetValue("")
			m.status = ""
			m.err = ""
			return m, m.loginInput.Focus()
		case "u":
			m.uploadPath.SetValue("")
			m.uploadKey.SetValue("")
			m.uploadAlgo = 0
			m.uploadFocus = 0
			m.state = stateUpload
			m.uploadKey.Blur()
			return m, m.uploadPath.Focus()
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.files)-1 {
				m.cursor++
			}
		case "d":
			if len(m.files) == 0 {
				m.err = "Нет файлов для скачивания"
				return m, nil
			}
			m.downloadIdx = m.cursor
			m.downloadKey.SetValue("")
			m.downloadOut.SetValue("")
			m.downloadFocus = 0
			m.state = stateDownload
			m.downloadOut.Blur()
			return m, m.downloadKey.Focus()
		case "x":
			if len(m.files) == 0 {
				m.err = "Нет файлов для удаления"
				return m, nil
			}
			id := m.files[m.cursor].ID
			m.loading = true
			return m, tea.Batch(apiCall("DELETE", "/api/files/"+id, m.token, nil, "delete"), m.spinner.Tick)
		}
	}
	return m, nil
}

func (m model) updateUpload(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.loading {
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "g":
			algo := "camellia"
			if m.uploadAlgo == 1 {
				algo = "loki97"
			}
			k, err := generateKeyHex(algo)
			if err != nil {
				m.err = err.Error()
				return m, nil
			}
			m.uploadKey.SetValue(k)
			m.err = ""
			m.status = "Генерирование ключа..."
			return m, nil
		case "esc":
			m.state = stateVault
			m.err = ""
			return m, nil
		case "tab":
			m.uploadFocus = (m.uploadFocus + 1) % 3
			return m.setUploadFocus()
		case "shift+tab":
			m.uploadFocus = (m.uploadFocus + 2) % 3
			return m.setUploadFocus()
		case " ":
			if m.uploadFocus == 2 {
				m.uploadAlgo = (m.uploadAlgo + 1) % 2
				return m, nil
			}
		case "enter":
			if m.uploadFocus == 2 {
				return m.doUpload()
			}
			m.uploadFocus = (m.uploadFocus + 1) % 3
			return m.setUploadFocus()
		}
	}
	var cmd tea.Cmd
	if m.uploadFocus == 0 {
		m.uploadPath, cmd = m.uploadPath.Update(msg)
	} else if m.uploadFocus == 1 {
		m.uploadKey, cmd = m.uploadKey.Update(msg)
	}
	return m, cmd
}

func (m model) setUploadFocus() (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	if m.uploadFocus == 0 {
		cmds = append(cmds, m.uploadPath.Focus())
	} else {
		m.uploadPath.Blur()
	}
	if m.uploadFocus == 1 {
		cmds = append(cmds, m.uploadKey.Focus())
	} else {
		m.uploadKey.Blur()
	}
	return m, tea.Batch(cmds...)
}

func (m model) doUpload() (tea.Model, tea.Cmd) {
	path := strings.Trim(strings.TrimSpace(m.uploadPath.Value()), `"`)
	if path == "" {
		m.err = "Укажите путь к файлу"
		return m, nil
	}
	algo := "camellia"
	if m.uploadAlgo == 1 {
		algo = "loki97"
	}

	keyHex := strings.TrimSpace(m.uploadKey.Value())
	if len(keyHex)%2 != 0 {
		m.err = "Ключ должен быть hex-строкой чётной длины"
		return m, nil
	}
	switch algo {
	case "camellia":
		if len(keyHex) != 32 {
			m.err = "Camellia требует 32 hex-символа (16 байт)"
			return m, nil
		}
	case "loki97":
		if len(keyHex) != 32 && len(keyHex) != 48 && len(keyHex) != 64 {
			m.err = "LOKI97 требует 32, 48 или 64 hex-символа"
			return m, nil
		}
	}

	key, err := hex.DecodeString(keyHex)
	if err != nil {
		m.err = "Неверный hex ключ: " + err.Error()
		return m, nil
	}
	plain, err := os.ReadFile(path)
	if err != nil {
		m.err = "Не удалось прочитать файл: " + err.Error()
		return m, nil
	}
	c, err := newCipher(algo, key)
	if err != nil {
		m.err = err.Error()
		return m, nil
	}
	cipherText, err := cipherbox.EncryptECB(c, plain)
	if err != nil {
		m.err = err.Error()
		return m, nil
	}
	body := map[string]any{
		"name":       filepath.Base(path),
		"algorithm":  algo,
		"plainSize":  len(plain),
		"ciphertext": base64.StdEncoding.EncodeToString(cipherText),
	}
	m.loading = true
	m.err = ""
	return m, tea.Batch(apiCall("POST", "/api/files", m.token, body, "upload"), m.spinner.Tick)
}

func (m model) updateDownload(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.loading {
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "esc":
			m.state = stateVault
			m.err = ""
			return m, nil
		case "tab", "shift+tab":
			m.downloadFocus = (m.downloadFocus + 1) % 2
			if m.downloadFocus == 0 {
				m.downloadOut.Blur()
				return m, m.downloadKey.Focus()
			}
			m.downloadKey.Blur()
			return m, m.downloadOut.Focus()
		case "enter":
			id := m.files[m.downloadIdx].ID
			m.loading = true
			m.err = ""
			return m, tea.Batch(apiCall("GET", "/api/files/"+id, m.token, nil, "download"), m.spinner.Tick)
		}
	}
	var cmd tea.Cmd
	if m.downloadFocus == 0 {
		m.downloadKey, cmd = m.downloadKey.Update(msg)
	} else {
		m.downloadOut, cmd = m.downloadOut.Update(msg)
	}
	return m, cmd
}

func (m model) View() string {
	var b string
	switch m.state {
	case stateAuth:
		b = m.viewAuth()
	case stateVault:
		b = m.viewVault()
	case stateUpload:
		b = m.viewUpload()
	case stateDownload:
		b = m.viewDownload()
	}
	if m.err != "" {
		b += "\n" + errorStyle.Render("Ошибка: "+m.err)
	}
	if m.status != "" {
		b += "\n" + okStyle.Render(m.status)
	}
	if m.loading {
		b += "\n" + m.spinner.View() + " Выполняется запрос..."
	}
	return b
}

func (m model) viewAuth() string {
	loginView := blurredStyle.Render("Логин:    ") + m.loginInput.View()
	if m.authFocus == 0 {
		loginView = focusedStyle.Render("Логин:    ") + m.loginInput.View()
	}
	passwordView := blurredStyle.Render("Пароль:   ") + m.passwordInput.View()
	if m.authFocus == 1 {
		passwordView = focusedStyle.Render("Пароль:   ") + m.passwordInput.View()
	}
	loginBtn := buttonStyle.Render("Войти")
	if m.authFocus == 2 {
		loginBtn = buttonActive.Render("Войти")
	}
	registerBtn := buttonStyle.Render("Зарегистрироваться")
	if m.authFocus == 3 {
		registerBtn = buttonActive.Render("Зарегистрироваться")
	}
	help := helpStyle.Render("Tab — переключить · Enter — выполнить · Ctrl+C — выход")
	return strings.Join([]string{
		titleStyle.Render("Криптографическое файловое хранилище"),
		"",
		loginView,
		passwordView,
		"",
		loginBtn + "  " + registerBtn,
		"",
		help,
	}, "\n")
}

func (m model) viewVault() string {
	user := subtitleStyle.Render("Пользователь: ") + m.user
	var fileLines []string
	if len(m.files) == 0 {
		fileLines = append(fileLines, "  (файлов нет)")
	} else {
		for i, f := range m.files {
			line := fmt.Sprintf("  %-30s %-10s %6d байт", f.Name, f.Algorithm, f.PlainSize)
			if i == m.cursor {
				line = selectedStyle.Render(line)
			}
			fileLines = append(fileLines, line)
		}
	}
	help := helpStyle.Render("↑/↓ — выбор · d — скачать · x — удалить · u — загрузить · r — обновить · l — выйти · q — выход")
	inner := strings.Join([]string{user, "", strings.Join(fileLines, "\n")}, "\n")
	return strings.Join([]string{
		titleStyle.Render("Файловое хранилище"),
		"",
		boxStyle.Render(inner),
		"",
		help,
	}, "\n")
}

func (m model) viewUpload() string {
	pathLabel := "Путь к файлу: "
	if m.uploadFocus == 0 {
		pathLabel = focusedStyle.Render(pathLabel)
	}
	keyLabel := "Ключ (hex):   "
	if m.uploadFocus == 1 {
		keyLabel = focusedStyle.Render(keyLabel)
	}
	algoLabel := "Алгоритм:     "
	if m.uploadFocus == 2 {
		algoLabel = focusedStyle.Render(algoLabel)
	}
	camellia := "( ) Camellia"
	loki := "( ) LOKI97"
	if m.uploadAlgo == 0 {
		camellia = "(•) Camellia"
	} else {
		loki = "(•) LOKI97"
	}
	help := helpStyle.Render("Tab — переключить · Space — выбрать алгоритм · g — сгенерировать ключ · Enter — загрузить · Esc — отмена")
	return strings.Join([]string{
		titleStyle.Render("Загрузка файла"),
		"",
		pathLabel + m.uploadPath.View(),
		keyLabel + m.uploadKey.View(),
		algoLabel + camellia + "   " + loki,
		"",
		help,
	}, "\n")
}

func (m model) viewDownload() string {
	var file FileRecord
	if m.downloadIdx >= 0 && m.downloadIdx < len(m.files) {
		file = m.files[m.downloadIdx]
	}
	info := subtitleStyle.Render(fmt.Sprintf("%s · %s · %d байт", file.Name, file.Algorithm, file.PlainSize))
	keyLabel := "Ключ (hex): "
	if m.downloadFocus == 0 {
		keyLabel = focusedStyle.Render(keyLabel)
	}
	outLabel := "Сохранить в: "
	if m.downloadFocus == 1 {
		outLabel = focusedStyle.Render(outLabel)
	}
	help := helpStyle.Render("Tab — переключить поле · Enter — скачать и расшифровать · Esc — отмена")
	return strings.Join([]string{
		titleStyle.Render("Скачивание файла"),
		"",
		info,
		"",
		keyLabel + m.downloadKey.View(),
		outLabel + m.downloadOut.View(),
		"",
		help,
	}, "\n")
}

func main() {
	p := tea.NewProgram(initialModel(), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Println("Ошибка:", err)
		os.Exit(1)
	}
}
