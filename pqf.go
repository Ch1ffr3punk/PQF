package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"image/color"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/mlkem768"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/awnumar/memguard"
	"golang.org/x/crypto/argon2"
)

const paddingBlockSize = 1024

const (
	argon2Time    = 4
	argon2Memory  = 128 * 1024
	argon2Threads = 4
	argon2KeyLen  = 32
	saltLen       = 16
)

const minPassphraseLen = 15

const (
	maxDecryptAttempts = 5
	rateLimitDuration  = time.Minute
)

const (
	autoLockDuration      = 15 * time.Minute
	clipboardClearDelay   = 45 * time.Second
	autoLockCheckInterval = 5 * time.Second
)

const vaultFile = "vault.enc"
const portableMarker = ".PQF-portable"
const vaultMagic = "PQF v1\n"
const vaultHeaderLen = len(vaultMagic) + 4 + 8 + saltLen

const (
	azGroupSize     = 4
	azGroupsPerLine = 12
)

type entity struct {
	pub  []byte
	sec  []byte
	name string
}

func (e *entity) isIdentity() bool { return len(e.pub) > 0 && len(e.sec) > 0 }
func (e *entity) isPeer() bool     { return len(e.pub) > 0 && len(e.sec) == 0 }

var nameRegex = regexp.MustCompile(`^[a-zA-Z0-9-_]+$`)

type blueTheme struct {
	base fyne.Theme
}

func (p *blueTheme) Font(s fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(s)
}

func (p *blueTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 3, G: 77, B: 162, A: 255}
	case theme.ColorNameForegroundOnPrimary:
		return color.White
	case theme.ColorNameHyperlink:
		return color.NRGBA{R: 3, G: 77, B: 162, A: 255}
	default:
		return p.base.Color(name, variant)
	}
}

func (p *blueTheme) Icon(name fyne.ThemeIconName) fyne.Resource { return p.base.Icon(name) }
func (p *blueTheme) Size(name fyne.ThemeSizeName) float32      { return p.base.Size(name) }

type ScrollableEntry struct {
	widget.BaseWidget
	internal *widget.Entry
}

func NewScrollableEntry() *ScrollableEntry {
	se := &ScrollableEntry{}
	se.internal = widget.NewMultiLineEntry()
	se.internal.Wrapping = fyne.TextWrapOff
	se.internal.TextStyle = fyne.TextStyle{Monospace: true}
	se.ExtendBaseWidget(se)
	return se
}

func (se *ScrollableEntry) SetText(text string)          { se.internal.SetText(text) }
func (se *ScrollableEntry) GetText() string              { return se.internal.Text }
func (se *ScrollableEntry) SetPlaceHolder(text string)   { se.internal.SetPlaceHolder(text) }
func (se *ScrollableEntry) SetOnChanged(fn func(string)) { se.internal.OnChanged = fn }
func (se *ScrollableEntry) Entry() *widget.Entry         { return se.internal }

func (se *ScrollableEntry) CreateRenderer() fyne.WidgetRenderer {
	return &scrollableEntryRenderer{se: se}
}

type scrollableEntryRenderer struct{ se *ScrollableEntry }

func (r *scrollableEntryRenderer) Layout(size fyne.Size) { r.se.internal.Resize(size) }
func (r *scrollableEntryRenderer) MinSize() fyne.Size    { return r.se.internal.MinSize() }
func (r *scrollableEntryRenderer) Refresh()              { r.se.internal.Refresh() }
func (r *scrollableEntryRenderer) Objects() []fyne.CanvasObject {
	return []fyne.CanvasObject{r.se.internal}
}
func (r *scrollableEntryRenderer) Destroy() {}

func azEncode(input byte, secondChannel bool) rune {
	switch {
	case input <= 9 && secondChannel:
		return rune(input + 'A')
	case input <= 9:
		return rune(input + 'Q')
	case input >= 10 && input <= 15:
		return rune(input - 10 + 'K')
	default:
		panic("Invalid input")
	}
}

func azDecode(input rune) (byte, bool, bool) {
	switch {
	case input >= 'A' && input <= 'J':
		return byte(input - 'A'), false, true
	case input >= 'Q' && input <= 'Z':
		return byte(input - 'Q'), true, true
	case input >= 'K' && input <= 'P':
		return byte(input-'K') + 10, false, true
	default:
		return 0, false, false
	}
}

func azEncodeBinary(input []byte) string {
	var result strings.Builder
	secondChannel := false
	groupsInLine := 0
	charactersInGroup := 0

	totalChars := len(input) * 2
	written := 0

	for _, b := range input {
		high := b >> 4
		low := b & 0x0F

		encodedHigh := azEncode(high, secondChannel)
		encodedLow := azEncode(low, !secondChannel)

		result.WriteRune(encodedHigh)
		result.WriteRune(encodedLow)
		charactersInGroup += 2
		written += 2

		if charactersInGroup >= azGroupSize {
			if written < totalChars {
				result.WriteRune(' ')
			}
			charactersInGroup = 0
			groupsInLine++

			if groupsInLine == azGroupsPerLine {
				result.WriteString("\n")
				groupsInLine = 0
			}
		}

		secondChannel = !secondChannel
	}

	return result.String() + "\n"
}

func azDecodeBinary(input string) ([]byte, error) {
	var result []byte

	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		if r == '0' {
			return 'O'
		}
		return r
	}, input)

	for i := 0; i < len(cleaned); i += 2 {
		if i+1 >= len(cleaned) {
			break
		}

		highChar := rune(cleaned[i])
		lowChar := rune(cleaned[i+1])

		decodedHigh, _, okHigh := azDecode(highChar)
		decodedLow, _, okLow := azDecode(lowChar)

		if !okHigh || !okLow {
			return nil, fmt.Errorf("invalid AZ character at position %d: %q%q", i, highChar, lowChar)
		}

		result = append(result, decodedHigh<<4|decodedLow)
	}

	return result, nil
}

func azEncodeWithCRC(input []byte) string {
	crc := crc32.ChecksumIEEE(input)
	buf := make([]byte, len(input)+4)
	copy(buf, input)
	binary.BigEndian.PutUint32(buf[len(input):], crc)
	return azEncodeBinary(buf)
}

func azDecodeWithCRC(input string) ([]byte, error) {
	raw, err := azDecodeBinary(input)
	if err != nil {
		return nil, err
	}
	if len(raw) < 4 {
		return nil, fmt.Errorf("decoded data too short for CRC check (%d bytes)", len(raw))
	}
	data := raw[:len(raw)-4]
	want := binary.BigEndian.Uint32(raw[len(raw)-4:])
	got := crc32.ChecksumIEEE(data)
	if want != got {
		return nil, fmt.Errorf("CRC mismatch: OCR error or corrupted input (expected %08x, got %08x)", want, got)
	}
	return data, nil
}

func securePadMessage(data []byte) []byte {
	paddingNeeded := paddingBlockSize - (len(data) % paddingBlockSize)
	if paddingNeeded == paddingBlockSize {
		return data
	}
	paddedData := make([]byte, len(data)+paddingNeeded)
	copy(paddedData, data)
	paddedData[len(data)] = 0x80
	return paddedData
}

func secureUnpadMessage(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("cannot unpad empty data")
	}
	if len(data)%paddingBlockSize != 0 {
		return nil, errors.New("invalid block size for unpadding")
	}
	lastIndex := -1
	for i := len(data) - 1; i >= 0; i-- {
		if data[i] == 0x80 {
			lastIndex = i
			break
		}
		if data[i] != 0x00 {
			return nil, errors.New("invalid padding format: unexpected non-zero byte")
		}
	}
	if lastIndex == -1 {
		return nil, errors.New("no padding marker found")
	}
	return data[:lastIndex], nil
}

func formatBase64RFC(data string) string {
	var result strings.Builder
	for i := 0; i < len(data); i += 76 {
		end := i + 76
		if end > len(data) {
			end = len(data)
		}
		result.WriteString(data[i:end])
		result.WriteString("\r\n")
	}
	return result.String()
}

func decodeFormattedBase64(data string) ([]byte, error) {
	cleanData := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, data)
	return base64.StdEncoding.DecodeString(cleanData)
}

func vaultDir() string {
	if d := os.Getenv("PQFDIR"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		if dir, ok := portableDir(); ok {
			return dir
		}
	}
	root := fyne.CurrentApp().Storage().RootURI()
	if root == nil {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".PQF")
	}
	return root.Path()
}

func portableDir() (string, bool) {
	if runtime.GOOS != "windows" {
		return "", false
	}
	exePath, err := os.Executable()
	if err != nil {
		return "", false
	}
	exeDir := filepath.Dir(exePath)
	marker := filepath.Join(exeDir, portableMarker)
	if _, err := os.Stat(marker); err == nil {
		return filepath.Join(exeDir, ".PQF"), true
	}
	return "", false
}

func setPortableMode() error {
	if runtime.GOOS != "windows" {
		return errors.New("portable mode is only available on Windows")
	}
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	marker := filepath.Join(filepath.Dir(exePath), portableMarker)
	return os.WriteFile(marker, []byte("portable"), 0600)
}

func vaultPath() string {
	return filepath.Join(vaultDir(), vaultFile)
}

func vaultExists() bool {
	_, err := os.Stat(vaultPath())
	return err == nil
}

func aesGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func aesGCMDecrypt(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ct := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

func deriveKey(passphrase []byte, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

func packMap(entries map[string][]byte) []byte {
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf []byte
	for _, name := range names {
		content := entries[name]
		lenBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(lenBuf, uint32(len(name)))
		buf = append(buf, lenBuf...)
		buf = append(buf, []byte(name)...)
		binary.LittleEndian.PutUint32(lenBuf, uint32(len(content)))
		buf = append(buf, lenBuf...)
		buf = append(buf, content...)
	}
	return buf
}

func unpackMap(data []byte) (map[string][]byte, error) {
	result := make(map[string][]byte)
	offset := 0
	for offset < len(data) {
		if offset+4 > len(data) {
			return nil, errors.New("corrupted vault data")
		}
		nameLen := int(binary.LittleEndian.Uint32(data[offset:]))
		offset += 4
		if offset+nameLen > len(data) {
			return nil, errors.New("corrupted vault data")
		}
		name := string(data[offset : offset+nameLen])
		offset += nameLen
		if offset+4 > len(data) {
			return nil, errors.New("corrupted vault data")
		}
		contentLen := int(binary.LittleEndian.Uint32(data[offset:]))
		offset += 4
		if offset+contentLen > len(data) {
			return nil, errors.New("corrupted vault data")
		}
		content := data[offset : offset+contentLen]
		offset += contentLen
		result[name] = append([]byte(nil), content...)
	}
	return result, nil
}

func parseVaultBlob(data []byte) (attempts uint32, lastAttempt int64, salt []byte, encrypted []byte, err error) {
	if len(data) < vaultHeaderLen {
		return 0, 0, nil, nil, errors.New("vault blob too short")
	}
	if string(data[:len(vaultMagic)]) != vaultMagic {
		return 0, 0, nil, nil, errors.New("invalid vault format: missing version header")
	}
	offset := len(vaultMagic)
	attempts = binary.LittleEndian.Uint32(data[offset:])
	offset += 4
	lastAttempt = int64(binary.LittleEndian.Uint64(data[offset:]))
	offset += 8
	salt = make([]byte, saltLen)
	copy(salt, data[offset:offset+saltLen])
	offset += saltLen
	encrypted = make([]byte, len(data)-offset)
	copy(encrypted, data[offset:])
	return attempts, lastAttempt, salt, encrypted, nil
}

func buildVaultBlob(salt []byte, encrypted []byte, attempts uint32, lastAttempt int64) []byte {
	buf := make([]byte, 0, vaultHeaderLen+len(encrypted))
	buf = append(buf, []byte(vaultMagic)...)
	attemptsBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(attemptsBuf, attempts)
	buf = append(buf, attemptsBuf...)
	lastAttemptBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(lastAttemptBuf, uint64(lastAttempt))
	buf = append(buf, lastAttemptBuf...)
	buf = append(buf, salt...)
	buf = append(buf, encrypted...)
	return buf
}

func encryptVault(entries map[string][]byte, passphrase *memguard.LockedBuffer) (salt []byte, encrypted []byte, err error) {
	salt = make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	rawKey := deriveKey(passphrase.Bytes(), salt)
	keyBuf := memguard.NewBufferFromBytes(rawKey)
	defer keyBuf.Destroy()

	packed := packMap(entries)
	packedBuf := memguard.NewBufferFromBytes(packed)
	defer packedBuf.Destroy()

	encrypted, err = aesGCMEncrypt(keyBuf.Bytes(), packedBuf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return salt, encrypted, nil
}

func decryptVault(salt []byte, encrypted []byte, passphrase *memguard.LockedBuffer) (map[string][]byte, error) {
	rawKey := deriveKey(passphrase.Bytes(), salt)
	keyBuf := memguard.NewBufferFromBytes(rawKey)
	defer keyBuf.Destroy()

	plaintext, err := aesGCMDecrypt(keyBuf.Bytes(), encrypted)
	if err != nil {
		return nil, errors.New("authentication failed: incorrect passphrase or corrupted vault")
	}
	plainBuf := memguard.NewBufferFromBytes(plaintext)
	defer plainBuf.Destroy()
	return unpackMap(plainBuf.Bytes())
}

func saveVault(entries map[string][]byte, passphrase *memguard.LockedBuffer, attempts uint32, lastAttempt int64) error {
	salt, encrypted, err := encryptVault(entries, passphrase)
	if err != nil {
		return err
	}
	blob := buildVaultBlob(salt, encrypted, attempts, lastAttempt)
	if err := os.MkdirAll(vaultDir(), 0700); err != nil {
		return err
	}
	return os.WriteFile(vaultPath(), blob, 0600)
}

func loadVault(passphrase *memguard.LockedBuffer) (map[string][]byte, uint32, int64, error) {
	data, err := os.ReadFile(vaultPath())
	if err != nil {
		return nil, 0, 0, err
	}
	attempts, lastAttempt, salt, encrypted, err := parseVaultBlob(data)
	if err != nil {
		return nil, 0, 0, err
	}
	entries, err := decryptVault(salt, encrypted, passphrase)
	if err != nil {
		return nil, 0, 0, err
	}
	return entries, attempts, lastAttempt, nil
}

func loadVaultLockout() (uint32, int64, error) {
	data, err := os.ReadFile(vaultPath())
	if err != nil {
		return 0, 0, err
	}
	attempts, lastAttempt, _, _, err := parseVaultBlob(data)
	if err != nil {
		return 0, 0, err
	}
	return attempts, lastAttempt, nil
}

type PQFApp struct {
	app             fyne.App
	window          fyne.Window
	textArea        *ScrollableEntry
	statusLabel     *widget.Label
	isDarkTheme     bool
	themeSwitch     *widget.Button
	infoBtn         *widget.Button
	clearBtn        *widget.Button
	deleteBtn       *widget.Button
	importBtn       *widget.Button
	exportBtn       *widget.Button
	scannedPubKey   string
	mu              sync.Mutex
	decryptAttempts int
	lastAttempt     time.Time
	vaultMu         sync.RWMutex
	vaultEntries    map[string][]byte
	vaultPass       *memguard.LockedBuffer
	vaultUnlocked   bool
	lastActivity    atomic.Int64
	clipboardMu     sync.Mutex
	clipboardValue  string
}

func (a *PQFApp) touchActivity() {
	a.lastActivity.Store(time.Now().UnixNano())
}

func (a *PQFApp) secureCopy(text string) {
	a.window.Clipboard().SetContent(text)
	a.clipboardMu.Lock()
	a.clipboardValue = text
	a.clipboardMu.Unlock()
	go func() {
		time.Sleep(clipboardClearDelay)
		a.clipboardMu.Lock()
		expected := a.clipboardValue
		a.clipboardMu.Unlock()
		if expected == "" {
			return
		}
		if a.window != nil && a.window.Clipboard() != nil {
			if a.window.Clipboard().Content() == expected {
				a.window.Clipboard().SetContent("")
			}
		}
		a.clipboardMu.Lock()
		if a.clipboardValue == expected {
			a.clipboardValue = ""
		}
		a.clipboardMu.Unlock()
	}()
}

func (a *PQFApp) saveVaultLockout() {
	data, err := os.ReadFile(vaultPath())
	if err != nil {
		return
	}
	_, _, salt, encrypted, err := parseVaultBlob(data)
	if err != nil {
		return
	}
	a.mu.Lock()
	attempts := uint32(a.decryptAttempts)
	lastAttempt := a.lastAttempt.Unix()
	a.mu.Unlock()
	blob := buildVaultBlob(salt, encrypted, attempts, lastAttempt)
	_ = os.WriteFile(vaultPath(), blob, 0600)
}

func (a *PQFApp) listIdentities() []string {
	a.vaultMu.RLock()
	defer a.vaultMu.RUnlock()
	var out []string
	for name, content := range a.vaultEntries {
		e := parseEntityFromPEM(name, content)
		if e != nil && e.isIdentity() {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (a *PQFApp) listPeers() []string {
	a.vaultMu.RLock()
	defer a.vaultMu.RUnlock()
	var out []string
	for name, content := range a.vaultEntries {
		e := parseEntityFromPEM(name, content)
		if e != nil && e.isPeer() {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (a *PQFApp) getEntity(name string) *entity {
	a.vaultMu.RLock()
	defer a.vaultMu.RUnlock()
	content, ok := a.vaultEntries[name]
	if !ok {
		return nil
	}
	return parseEntityFromPEM(name, content)
}

func (a *PQFApp) putEntity(name string, pemData []byte) {
	a.vaultMu.Lock()
	defer a.vaultMu.Unlock()
	a.vaultEntries[name] = append([]byte(nil), pemData...)
}

func (a *PQFApp) deleteEntity(name string) {
	a.vaultMu.Lock()
	defer a.vaultMu.Unlock()
	delete(a.vaultEntries, name)
}

func parseEntityFromPEM(name string, data []byte) *entity {
	e := &entity{name: name}
	rest := data
	for {
		block, remainder := pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "ML-KEM-768 PRIVATE KEY":
			e.sec = append([]byte(nil), block.Bytes...)
		case "ML-KEM-768 PUBLIC KEY":
			e.pub = append([]byte(nil), block.Bytes...)
		}
		rest = remainder
	}
	if len(e.pub) == 0 && len(e.sec) == 0 {
		return nil
	}
	return e
}

func (a *PQFApp) askPassphrase(title, okLabel string, callback func(*memguard.LockedBuffer)) {
	passEntry := widget.NewPasswordEntry()
	passEntry.SetPlaceHolder(fmt.Sprintf(""))
	passEntry.Validator = func(s string) error {
		if len([]rune(s)) < minPassphraseLen {
			return fmt.Errorf("passphrase must be at least %d characters", minPassphraseLen)
		}
		return nil
	}
	items := []*widget.FormItem{widget.NewFormItem("Passphrase", passEntry)}
	dialog.ShowForm(title, okLabel, "Cancel", items, func(confirmed bool) {
		if !confirmed {
			return
		}
		if err := passEntry.Validate(); err != nil {
			dialog.ShowError(err, a.window)
			return
		}
		buf := memguard.NewBufferFromBytes([]byte(passEntry.Text))
		passEntry.SetText("")
		passEntry.Refresh()
		a.touchActivity()
		callback(buf)
	}, a.window)
}

func (a *PQFApp) askPassphraseConfirm(title string, callback func(*memguard.LockedBuffer)) {
	passEntry := widget.NewPasswordEntry()
	passEntry.SetPlaceHolder(fmt.Sprintf(""))
	passEntry.Validator = func(s string) error {
		if len([]rune(s)) < minPassphraseLen {
			return fmt.Errorf("passphrase must be at least %d characters", minPassphraseLen)
		}
		return nil
	}
	confirmEntry := widget.NewPasswordEntry()
	confirmEntry.SetPlaceHolder("")
	items := []*widget.FormItem{
		widget.NewFormItem("Passphrase", passEntry),
		widget.NewFormItem("Confirm", confirmEntry),
	}
	dialog.ShowForm(title, "OK", "Cancel", items, func(confirmed bool) {
		if !confirmed {
			return
		}
		if err := passEntry.Validate(); err != nil {
			dialog.ShowError(err, a.window)
			return
		}
		if passEntry.Text != confirmEntry.Text {
			dialog.ShowError(errors.New("passphrases do not match"), a.window)
			return
		}
		buf := memguard.NewBufferFromBytes([]byte(passEntry.Text))
		passEntry.SetText("")
		confirmEntry.SetText("")
		a.touchActivity()
		callback(buf)
	}, a.window)
}

func (a *PQFApp) ensureVaultUnlocked(callback func()) {
	a.vaultMu.RLock()
	unlocked := a.vaultUnlocked
	a.vaultMu.RUnlock()
	if unlocked {
		a.touchActivity()
		callback()
		return
	}
	if !vaultExists() {
		if runtime.GOOS == "windows" {
			a.askVaultLocation(func() {
				a.createNewVault(callback)
			})
			return
		}
		a.createNewVault(callback)
		return
	}
	a.askPassphrase("Unlock Vault", "Unlock", func(pass *memguard.LockedBuffer) {
		a.mu.Lock()
		now := time.Now()
		if now.Sub(a.lastAttempt) > rateLimitDuration {
			a.decryptAttempts = 0
		}
		a.lastAttempt = now
		if a.decryptAttempts >= maxDecryptAttempts {
			a.mu.Unlock()
			pass.Destroy()
			dialog.ShowError(errors.New("rate limited: too many failed passphrase attempts"), a.window)
			return
		}
		a.mu.Unlock()

		entries, attempts, lastAttempt, err := loadVault(pass)
		if err != nil {
			pass.Destroy()
			a.mu.Lock()
			a.decryptAttempts++
			a.lastAttempt = time.Now()
			a.mu.Unlock()
			a.saveVaultLockout()
			dialog.ShowError(err, a.window)
			return
		}
		a.mu.Lock()
		a.decryptAttempts = 0
		a.lastAttempt = time.Time{}
		a.mu.Unlock()
		a.vaultMu.Lock()
		a.vaultEntries = entries
		a.vaultPass = pass
		a.vaultUnlocked = true
		a.vaultMu.Unlock()
		a.mu.Lock()
		a.decryptAttempts = int(attempts)
		a.lastAttempt = time.Unix(lastAttempt, 0)
		a.mu.Unlock()
		a.saveVaultLockout()
		a.touchActivity()
		a.statusLabel.SetText("Vault unlocked")
		callback()
	})
}

func (a *PQFApp) askVaultLocation(callback func()) {
	if runtime.GOOS != "windows" {
		callback()
		return
	}
	exePath, err := os.Executable()
	if err != nil {
		callback()
		return
	}
	exeDir := filepath.Dir(exePath)
	marker := filepath.Join(exeDir, portableMarker)
	if _, err := os.Stat(marker); err == nil {
		callback()
		return
	}
	if _, err := os.Stat(filepath.Join(exeDir, ".PQF", vaultFile)); err == nil {
		callback()
		return
	}
	dialog.ShowConfirm(
		"Vault Location",
		"Store the vault next to the executable (portable mode)?\n\n"+
			"Yes  → Portable (USB stick friendly)\n"+
			"No   → Standard user directory",
		func(portable bool) {
			if portable {
				if err := setPortableMode(); err != nil {
					dialog.ShowError(err, a.window)
				}
			}
			callback()
		},
		a.window,
	)
}

func (a *PQFApp) createNewVault(callback func()) {
	a.askPassphraseConfirm("Create Vault Passphrase", func(pass *memguard.LockedBuffer) {
		a.vaultMu.Lock()
		a.vaultEntries = map[string][]byte{}
		a.vaultPass = pass
		a.vaultUnlocked = true
		a.vaultMu.Unlock()

		a.mu.Lock()
		a.decryptAttempts = 0
		a.lastAttempt = time.Time{}
		a.mu.Unlock()

		if err := saveVault(map[string][]byte{}, pass, 0, 0); err != nil {
			dialog.ShowError(err, a.window)
			a.vaultMu.Lock()
			a.vaultUnlocked = false
			a.vaultMu.Unlock()
			return
		}
		a.touchActivity()
		a.statusLabel.SetText("New vault created at " + vaultDir())
		callback()
	})
}

func (a *PQFApp) persistVault() {
	a.vaultMu.RLock()
	pass := a.vaultPass
	entries := a.vaultEntries
	unlocked := a.vaultUnlocked
	a.vaultMu.RUnlock()
	if !unlocked || pass == nil {
		return
	}
	a.mu.Lock()
	attempts := uint32(a.decryptAttempts)
	lastAttempt := a.lastAttempt.Unix()
	a.mu.Unlock()
	snapshot := make(map[string][]byte, len(entries))
	for k, v := range entries {
		snapshot[k] = v
	}
	if err := saveVault(snapshot, pass, attempts, lastAttempt); err != nil {
		dialog.ShowError(err, a.window)
	}
}

func (a *PQFApp) lockVault() {
	a.vaultMu.Lock()
	if a.vaultPass != nil {
		a.vaultPass.Destroy()
		a.vaultPass = nil
	}
	for k := range a.vaultEntries {
		if content, ok := a.vaultEntries[k]; ok {
			for i := range content {
				content[i] = 0
			}
		}
		delete(a.vaultEntries, k)
	}
	a.vaultEntries = map[string][]byte{}
	a.vaultUnlocked = false
	a.vaultMu.Unlock()
	a.textArea.SetText("")
	a.window.Clipboard().SetContent("")
}

func (a *PQFApp) startAutoLock() {
	a.touchActivity()
	go func() {
		ticker := time.NewTicker(autoLockCheckInterval)
		defer ticker.Stop()
		for range ticker.C {
			a.vaultMu.RLock()
			unlocked := a.vaultUnlocked
			a.vaultMu.RUnlock()
			if !unlocked {
				continue
			}
			last := time.Unix(0, a.lastActivity.Load())
			if time.Since(last) >= autoLockDuration {
				fyne.Do(func() {
					a.lockVault()
					a.statusLabel.SetText("Vault locked (inactivity)")
					dialog.ShowInformation("",
						fmt.Sprintf("Vault locked after %s of inactivity", autoLockDuration),
						a.window)
				})
			}
		}
	}()
}

func (a *PQFApp) clearText() {
	a.touchActivity()
	a.textArea.SetText("")
	a.window.Clipboard().SetContent("")
	a.statusLabel.SetText("Text and clipboard cleared")
}

func (a *PQFApp) toggleTheme() {
	if a.isDarkTheme {
		a.app.Settings().SetTheme(&blueTheme{base: theme.LightTheme()})
		a.isDarkTheme = false
		a.themeSwitch.SetText("🌙")
	} else {
		a.app.Settings().SetTheme(&blueTheme{base: theme.DarkTheme()})
		a.isDarkTheme = true
		a.themeSwitch.SetText("☀️")
	}
}

func (a *PQFApp) showInfoPopup() {
	projURL, _ := url.Parse("https://github.com/Ch1ffr3punk/PQF")
	projectLink := widget.NewHyperlink("An Open Source project", projURL)
	okButton := widget.NewButton("OK", func() {
		if overlays := a.window.Canvas().Overlays(); overlays.Top() != nil {
			overlays.Remove(overlays.Top())
		}
	})
	okButton.Importance = widget.HighImportance
	content := container.NewVBox(
		widget.NewLabelWithStyle("Post Quantum Fax v0.1.0", fyne.TextAlignCenter, fyne.TextStyle{Bold: true}),
		widget.NewSeparator(),
		container.NewHBox(layout.NewSpacer(), projectLink, layout.NewSpacer()),
		widget.NewLabelWithStyle("released under the Apache 2.0 license", fyne.TextAlignCenter, fyne.TextStyle{}),
		widget.NewLabelWithStyle("© 2026 Ch1ffr3punk", fyne.TextAlignCenter, fyne.TextStyle{}),
		container.NewHBox(layout.NewSpacer(), okButton, layout.NewSpacer()),
	)
	dialog.ShowCustomWithoutButtons("", content, a.window)
}

func (a *PQFApp) cmdInit() {
	a.ensureVaultUnlocked(func() {
		dialog.ShowEntryDialog("Enter identity name", "self", func(name string) {
			if name == "" {
				return
			}
			if !nameRegex.MatchString(name) {
				dialog.ShowError(fmt.Errorf("invalid name: %s", name), a.window)
				return
			}
			if a.getEntity(name) != nil {
				dialog.ShowError(fmt.Errorf("identity '%s' already exists", name), a.window)
				return
			}

			dk, err := mlkem768.GenerateKey()
			if err != nil {
				dialog.ShowError(fmt.Errorf("key generation failed: %w", err), a.window)
				return
			}

			var pemBuf strings.Builder
			for _, b := range []*pem.Block{
				{Type: "ML-KEM-768 PRIVATE KEY", Bytes: dk.Bytes()},
				{Type: "ML-KEM-768 PUBLIC KEY", Bytes: dk.EncapsulationKey()},
			} {
				if err := pem.Encode(&pemBuf, b); err != nil {
					dialog.ShowError(err, a.window)
					return
				}
			}
			a.putEntity(name, []byte(pemBuf.String()))
			a.persistVault()
			a.touchActivity()

			pubPEM := pem.EncodeToMemory(&pem.Block{
				Type:  "ML-KEM-768 PUBLIC KEY",
				Bytes: dk.EncapsulationKey(),
			})
			pemEntry := widget.NewMultiLineEntry()
			pemEntry.SetText(string(pubPEM))
			pemEntry.Wrapping = fyne.TextWrapOff
			pemEntry.TextStyle = fyne.TextStyle{Monospace: true}
			pemScroll := container.NewScroll(pemEntry)
			pemScroll.SetMinSize(fyne.NewSize(480, 140))
			copyBtn := widget.NewButton("Copy to Clipboard", func() {
				a.secureCopy(string(pubPEM))
				a.statusLabel.SetText(fmt.Sprintf("Public key copied (auto-clears in %s)", clipboardClearDelay))
			})
			copyBtn.Importance = widget.HighImportance
			okBtn := widget.NewButton("OK", func() {
				for _, o := range a.window.Canvas().Overlays().List() {
					a.window.Canvas().Overlays().Remove(o)
				}
			})
			dialogContent := container.NewVBox(
				widget.NewLabelWithStyle(
					fmt.Sprintf("Identity '%s' created successfully", name),
					fyne.TextAlignCenter,
					fyne.TextStyle{Bold: true},
				),
				widget.NewSeparator(),
				widget.NewLabelWithStyle(
					"Share this public key with your peers:",
					fyne.TextAlignCenter,
					fyne.TextStyle{},
				),
				pemScroll,
				container.NewHBox(
					layout.NewSpacer(),
					copyBtn,
					layout.NewSpacer(),
					okBtn,
					layout.NewSpacer(),
				),
			)
			popup := widget.NewModalPopUp(dialogContent, a.window.Canvas())
			popup.Resize(fyne.NewSize(540, 320))
			popup.Show()
			a.statusLabel.SetText(fmt.Sprintf("Identity '%s' created", name))
		}, a.window)
	})
}

func (a *PQFApp) cmdAdd() {
	a.ensureVaultUnlocked(func() {
		nameEntry := widget.NewEntry()
		nameEntry.SetPlaceHolder("peer name")
		pemEntry := widget.NewMultiLineEntry()
		pemEntry.SetPlaceHolder("-----BEGIN ML-KEM-768 PUBLIC KEY-----\n...\n-----END ML-KEM-768 PUBLIC KEY-----")
		pemEntry.Wrapping = fyne.TextWrapOff
		pemEntry.TextStyle = fyne.TextStyle{Monospace: true}
		pemScroll := container.NewScroll(pemEntry)
		pemScroll.SetMinSize(fyne.NewSize(480, 160))

		pasteBtn := widget.NewButton("Paste from Clipboard", func() {
			clip := a.window.Clipboard().Content()
			if clip == "" {
				dialog.ShowError(fmt.Errorf("clipboard is empty"), a.window)
				return
			}
			pemEntry.SetText(clip)
			a.touchActivity()
			a.statusLabel.SetText("Pasted from clipboard")
		})
		pasteBtn.Importance = widget.HighImportance
		items := []*widget.FormItem{
			{Text: "Name", Widget: nameEntry},
			{Text: "Paste Key", Widget: pasteBtn},
			{Text: "", Widget: pemScroll},
		}
		dialog.ShowForm("Add Peer", "Add", "Cancel", items, func(confirmed bool) {
			if !confirmed {
				return
			}
			name := strings.TrimSpace(nameEntry.Text)
			if name == "" || !nameRegex.MatchString(name) {
				dialog.ShowError(fmt.Errorf("invalid name"), a.window)
				return
			}
			block, _ := pem.Decode([]byte(pemEntry.Text))
			if block == nil {
				dialog.ShowError(fmt.Errorf("no PEM block found in input"), a.window)
				return
			}
			if block.Type != "ML-KEM-768 PUBLIC KEY" {
				dialog.ShowError(fmt.Errorf("unexpected PEM block type: %q", block.Type), a.window)
				return
			}
			if a.getEntity(name) != nil {
				dialog.ShowError(fmt.Errorf("'%s' already exists", name), a.window)
				return
			}
			var pemBuf strings.Builder
			if err := pem.Encode(&pemBuf, &pem.Block{Type: "ML-KEM-768 PUBLIC KEY", Bytes: block.Bytes}); err != nil {
				dialog.ShowError(err, a.window)
				return
			}
			a.putEntity(name, []byte(pemBuf.String()))
			a.persistVault()
			a.touchActivity()
			a.scannedPubKey = ""
			a.statusLabel.SetText(fmt.Sprintf("Peer '%s' added", name))
		}, a.window)
	})
}

func (a *PQFApp) cmdImportIdentity() {
	a.ensureVaultUnlocked(func() {
		pemEntry := widget.NewMultiLineEntry()
		pemEntry.SetPlaceHolder("Paste the complete identity PEM here\n(both PRIVATE KEY and PUBLIC KEY blocks)")
		pemEntry.Wrapping = fyne.TextWrapOff
		pemEntry.TextStyle = fyne.TextStyle{Monospace: true}
		pemScroll := container.NewScroll(pemEntry)
		pemScroll.SetMinSize(fyne.NewSize(480, 200))

		pasteBtn := widget.NewButton("Paste from Clipboard", func() {
			clip := a.window.Clipboard().Content()
			if clip == "" {
				dialog.ShowError(fmt.Errorf("clipboard is empty"), a.window)
				return
			}
			pemEntry.SetText(clip)
			a.touchActivity()
			a.statusLabel.SetText("Pasted from clipboard")
		})
		pasteBtn.Importance = widget.HighImportance
		items := []*widget.FormItem{
			{Text: "Paste", Widget: pasteBtn},
			{Text: "", Widget: pemScroll},
		}
		dialog.ShowForm("Import Identity", "Import", "Cancel", items, func(confirmed bool) {
			if !confirmed {
				return
			}
			var sec, pub []byte
			rest := []byte(pemEntry.Text)
			for {
				block, remainder := pem.Decode(rest)
				if block == nil {
					break
				}
				switch block.Type {
				case "ML-KEM-768 PRIVATE KEY":
					sec = append([]byte(nil), block.Bytes...)
				case "ML-KEM-768 PUBLIC KEY":
					pub = append([]byte(nil), block.Bytes...)
				}
				rest = remainder
			}
			if len(sec) == 0 || len(pub) == 0 {
				dialog.ShowError(fmt.Errorf("identity must contain both PRIVATE and PUBLIC key blocks"), a.window)
				return
			}
			dialog.ShowEntryDialog("Enter name for imported identity", "imported", func(name string) {
				if name == "" || !nameRegex.MatchString(name) {
					dialog.ShowError(fmt.Errorf("invalid name"), a.window)
					return
				}
				if a.getEntity(name) != nil {
					dialog.ShowError(fmt.Errorf("'%s' already exists", name), a.window)
					return
				}
				var pemBuf strings.Builder
				for _, b := range []*pem.Block{
					{Type: "ML-KEM-768 PRIVATE KEY", Bytes: sec},
					{Type: "ML-KEM-768 PUBLIC KEY", Bytes: pub},
				} {
					pem.Encode(&pemBuf, b)
				}
				a.putEntity(name, []byte(pemBuf.String()))
				a.persistVault()
				a.touchActivity()
				a.statusLabel.SetText(fmt.Sprintf("Identity '%s' imported", name))
			}, a.window)
		}, a.window)
	})
}

func (a *PQFApp) cmdExportIdentity() {
	a.ensureVaultUnlocked(func() {
		identities := a.listIdentities()
		if len(identities) == 0 {
			dialog.ShowError(fmt.Errorf("no identities to export"), a.window)
			return
		}
		identitySelect := widget.NewSelect(identities, func(selected string) {})
		identitySelect.SetSelected(identities[0])
		items := []*widget.FormItem{
			{Text: "Identity", Widget: identitySelect},
		}
		dialog.ShowForm("Export Identity", "Export", "Cancel", items, func(confirmed bool) {
			if !confirmed {
				return
			}
			selected := identitySelect.Selected
			if selected == "" {
				return
			}
			ent := a.getEntity(selected)
			if ent == nil || !ent.isIdentity() {
				dialog.ShowError(fmt.Errorf("invalid identity"), a.window)
				return
			}
			var pemBuf strings.Builder
			for _, b := range []*pem.Block{
				{Type: "ML-KEM-768 PRIVATE KEY", Bytes: ent.sec},
				{Type: "ML-KEM-768 PUBLIC KEY", Bytes: ent.pub},
			} {
				pem.Encode(&pemBuf, b)
			}
			pemText := pemBuf.String()

			pemEntry := widget.NewMultiLineEntry()
			pemEntry.SetText(pemText)
			pemEntry.Wrapping = fyne.TextWrapOff
			pemEntry.TextStyle = fyne.TextStyle{Monospace: true}
			pemScroll := container.NewScroll(pemEntry)
			pemScroll.SetMinSize(fyne.NewSize(400, 140))
			copyBtn := widget.NewButton("Copy to Clipboard", func() {
				a.secureCopy(pemText)
				a.statusLabel.SetText(fmt.Sprintf("Identity '%s' copied (auto-clears in %s)", selected, clipboardClearDelay))
			})
			copyBtn.Importance = widget.HighImportance
			okBtn := widget.NewButton("OK", func() {
				for _, o := range a.window.Canvas().Overlays().List() {
					a.window.Canvas().Overlays().Remove(o)
				}
			})
			content := container.NewVBox(
				widget.NewLabelWithStyle(
					fmt.Sprintf("Identity '%s' — export PEM", selected),
					fyne.TextAlignCenter,
					fyne.TextStyle{Bold: true},
				),
				widget.NewSeparator(),
				pemScroll,
				container.NewHBox(
					layout.NewSpacer(),
					copyBtn,
					okBtn,
					layout.NewSpacer(),
				),
			)
			popup := widget.NewModalPopUp(content, a.window.Canvas())
			popup.Resize(fyne.NewSize(400, 140))
			popup.Show()
			a.touchActivity()
		}, a.window)
	})
}

func (a *PQFApp) cmdDelete() {
	a.ensureVaultUnlocked(func() {
		identities := a.listIdentities()
		peers := a.listPeers()
		all := append([]string{}, identities...)
		all = append(all, peers...)
		if len(all) == 0 {
			dialog.ShowInformation("", "No keys to delete", a.window)
			return
		}
		keySelect := widget.NewSelect(all, func(selected string) {})
		keySelect.SetSelected(all[0])
		items := []*widget.FormItem{
			{Text: "Key", Widget: keySelect},
		}
		dialog.ShowForm("Delete Key", "Delete", "Cancel", items, func(confirmed bool) {
			if !confirmed {
				return
			}
			selected := keySelect.Selected
			if selected == "" {
				return
			}
			dialog.ShowConfirm("Confirm Delete",
				fmt.Sprintf("Really delete '%s'?", selected),
				func(yes bool) {
					if !yes {
						return
					}
					a.deleteEntity(selected)
					a.persistVault()
					a.touchActivity()
					a.statusLabel.SetText(fmt.Sprintf("'%s' deleted", selected))
				}, a.window)
		}, a.window)
	})
}

func (a *PQFApp) cmdPad() {
	text := a.textArea.GetText()
	if text == "" {
		dialog.ShowError(fmt.Errorf("no text to pad"), a.window)
		return
	}
	padded := securePadMessage([]byte(text))
	b64 := base64.StdEncoding.EncodeToString(padded)
	a.textArea.SetText(formatBase64RFC(b64))
	a.touchActivity()
	a.statusLabel.SetText(fmt.Sprintf("Padded: %d -> %d bytes (Base64)", len(text), len(padded)))
}

func (a *PQFApp) cmdUnpad() {
	text := a.textArea.GetText()
	if text == "" {
		dialog.ShowError(fmt.Errorf("no text to unpad"), a.window)
		return
	}
	binaryData, err := decodeFormattedBase64(text)
	if err != nil {
		dialog.ShowError(fmt.Errorf("invalid Base64 data: %w", err), a.window)
		return
	}
	unpadded, err := secureUnpadMessage(binaryData)
	if err != nil {
		dialog.ShowError(err, a.window)
		return
	}
	a.textArea.SetText(string(unpadded))
	a.touchActivity()
	a.statusLabel.SetText("Message unpadded successfully")
}

func (a *PQFApp) cmdEncrypt() {
	a.ensureVaultUnlocked(func() {
		text := a.textArea.GetText()
		if strings.TrimSpace(text) == "" {
			dialog.ShowError(fmt.Errorf("no text to encrypt"), a.window)
			return
		}
		identities := a.listIdentities()
		if len(identities) == 0 {
			dialog.ShowError(fmt.Errorf("no identities found. Create one with Init"), a.window)
			return
		}
		peers := a.listPeers()
		if len(peers) == 0 {
			dialog.ShowError(fmt.Errorf("no peers found. Add one with Add"), a.window)
			return
		}
		recipientSelect := widget.NewSelect(peers, func(selected string) {})
		recipientSelect.SetSelected(peers[0])
		items := []*widget.FormItem{
			{Text: "Recipient", Widget: recipientSelect},
		}
		dialog.ShowForm("Encrypt", "Encrypt", "Cancel", items, func(confirmed bool) {
			if !confirmed {
				return
			}
			to := recipientSelect.Selected
			recv := a.getEntity(to)
			if recv == nil || len(recv.pub) == 0 {
				dialog.ShowError(fmt.Errorf("invalid recipient public key"), a.window)
				return
			}

			msgBuf := memguard.NewBufferFromBytes([]byte(text))
			defer msgBuf.Destroy()

			kemCT, sharedKey, err := mlkem768.Encapsulate(recv.pub)
			if err != nil {
				dialog.ShowError(fmt.Errorf("encapsulation failed: %w", err), a.window)
				return
			}

			aesCT, err := aesGCMEncrypt(sharedKey, msgBuf.Bytes())
			if err != nil {
				dialog.ShowError(fmt.Errorf("encryption failed: %w", err), a.window)
				return
			}

			ciphertext := append(kemCT, aesCT...)
			a.textArea.SetText(azEncodeWithCRC(ciphertext))
			a.touchActivity()
			a.statusLabel.SetText(fmt.Sprintf("Encrypted for '%s'", to))
		}, a.window)
	})
}

func (a *PQFApp) cmdDecrypt() {
	a.ensureVaultUnlocked(func() {
		raw := strings.TrimSpace(a.textArea.GetText())
		if raw == "" {
			dialog.ShowError(fmt.Errorf("no ciphertext in text area"), a.window)
			return
		}
		identities := a.listIdentities()
		if len(identities) == 0 {
			dialog.ShowError(fmt.Errorf("no identities found"), a.window)
			return
		}
		ciphertext, err := azDecodeWithCRC(raw)
		if err != nil {
			dialog.ShowError(fmt.Errorf("AZ decode failed: %w", err), a.window)
			return
		}
		if len(ciphertext) < mlkem768.CiphertextSize {
			dialog.ShowError(fmt.Errorf("ciphertext too short"), a.window)
			return
		}

		kemCT := ciphertext[:mlkem768.CiphertextSize]
		aesCT := ciphertext[mlkem768.CiphertextSize:]

		var decryptedMsg []byte
		found := false

		for _, identityName := range identities {
			myIdentity := a.getEntity(identityName)
			if myIdentity == nil || len(myIdentity.sec) == 0 {
				continue
			}

			dk, err := mlkem768.NewKeyFromSeed(myIdentity.sec)
			if err != nil {
				continue
			}

			sharedKey, err := mlkem768.Decapsulate(dk, kemCT)
			if err != nil {
				continue
			}

			plaintext, err := aesGCMDecrypt(sharedKey, aesCT)
			if err != nil {
				continue
			}

			decryptedMsg = plaintext
			found = true
			break
		}

		if !found {
			dialog.ShowError(errors.New("decryption failed: Unknown key pair or corrupted message"), a.window)
			return
		}

		msgBuf := memguard.NewBufferFromBytes(decryptedMsg)
		defer msgBuf.Destroy()

		a.textArea.SetText(string(msgBuf.Bytes()))
		a.touchActivity()
		a.statusLabel.SetText("Decryption successful")
	})
}

func isPrintable(data []byte) bool {
	for _, b := range data {
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b > 0x7E {
			return false
		}
	}
	return true
}

func (a *PQFApp) setupUI() {
	a.textArea = NewScrollableEntry()
	a.textArea.SetPlaceHolder("Enter text or paste ciphertext here...")
	a.textArea.SetOnChanged(func(string) {
		a.touchActivity()
	})
	a.statusLabel = widget.NewLabel("Ready")
	statusBar := container.NewVBox(
		widget.NewSeparator(),
		container.NewHBox(a.statusLabel),
	)
	a.themeSwitch = widget.NewButton("☀️", a.toggleTheme)
	a.themeSwitch.Importance = widget.LowImportance
	a.infoBtn = widget.NewButtonWithIcon("", theme.InfoIcon(), a.showInfoPopup)
	a.infoBtn.Importance = widget.LowImportance
	a.clearBtn = widget.NewButtonWithIcon("", theme.ContentClearIcon(), a.clearText)
	a.clearBtn.Importance = widget.LowImportance
	a.deleteBtn = widget.NewButtonWithIcon("", theme.DeleteIcon(), a.cmdDelete)
	a.deleteBtn.Importance = widget.LowImportance
	a.importBtn = widget.NewButtonWithIcon("", theme.DownloadIcon(), a.cmdImportIdentity)
	a.importBtn.Importance = widget.LowImportance
	a.exportBtn = widget.NewButtonWithIcon("", theme.UploadIcon(), a.cmdExportIdentity)
	a.exportBtn.Importance = widget.LowImportance

	topBar := container.NewHBox(
		layout.NewSpacer(),
		a.infoBtn,
		a.importBtn,
		a.exportBtn,
		a.deleteBtn,
		a.clearBtn,
		layout.NewSpacer(),
		a.themeSwitch,
	)

	btnInit := widget.NewButton("Init", a.cmdInit)
	btnAdd := widget.NewButton("Add", a.cmdAdd)
	btnPad := widget.NewButton("Pad", a.cmdPad)
	btnEncrypt := widget.NewButton("Encrypt", a.cmdEncrypt)
	btnDecrypt := widget.NewButton("Decrypt", a.cmdDecrypt)
	btnUnpad := widget.NewButton("Unpad", a.cmdUnpad)

	for _, btn := range []*widget.Button{btnInit, btnAdd, btnPad, btnEncrypt, btnDecrypt, btnUnpad} {
		btn.Importance = widget.HighImportance
	}

	row1 := container.New(layout.NewGridLayoutWithColumns(3), btnInit, btnAdd, btnPad)
	row2 := container.New(layout.NewGridLayoutWithColumns(3), btnEncrypt, btnDecrypt, btnUnpad)
	buttonContainer := container.NewVBox(row1, row2)

	scrollArea := container.NewScroll(a.textArea)
	scrollArea.SetMinSize(fyne.NewSize(400, 200))

	content := container.NewBorder(
		container.NewVBox(topBar, widget.NewSeparator(), buttonContainer),
		statusBar,
		nil,
		nil,
		scrollArea,
	)
	a.window.SetContent(content)
}

func main() {
	defer memguard.Purge()
	memguard.CatchInterrupt()
	myApp := app.NewWithID("oc2mx.net.pqf")
	myApp.Settings().SetTheme(&blueTheme{base: theme.DarkTheme()})
	window := myApp.NewWindow("Post Quantum Fax")
	window.Resize(fyne.NewSize(800, 600))
	window.CenterOnScreen()

	appState := &PQFApp{
		app:          myApp,
		window:       window,
		isDarkTheme:  true,
		vaultEntries: map[string][]byte{},
	}
	appState.setupUI()
	appState.startAutoLock()

	go func() {
		time.Sleep(500 * time.Millisecond)
		if vaultExists() {
			if attempts, lastAttempt, err := loadVaultLockout(); err == nil {
				appState.decryptAttempts = int(attempts)
				appState.lastAttempt = time.Unix(lastAttempt, 0)
			}
			fyne.Do(func() {
				appState.ensureVaultUnlocked(func() {})
			})
		}
	}()

	window.SetCloseIntercept(func() {
		appState.persistVault()
		appState.lockVault()
		memguard.Purge()
		window.Close()
	})
	window.ShowAndRun()
}
