package main

import (
	_ "embed"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed index.html
var indexHTML []byte

const (
	rootDir       = "/mnt/usb2_1"
	publicDir     = "/mnt/usb2_1/public"
	metaDir       = "/mnt/usb2_1/.moaaz-cloud"
	usersDir      = "/mnt/usb2_1/users"
	stateFile     = "/mnt/usb2_1/.moaaz-cloud/state.json"
	maxUploadSize = int64(1024 * 1024 * 1024)
	sessionHours  = 12
)

type Space struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Username     string `json:"username"`
	PasswordSalt string `json:"passwordSalt,omitempty"`
	PasswordHash string `json:"passwordHash,omitempty"`
	QuotaBytes   int64  `json:"quotaBytes"`
	Admin        bool   `json:"admin"`
	Owner        bool   `json:"owner,omitempty"`
	Guest        bool   `json:"guest,omitempty"`
	CanUpload    bool   `json:"canUpload"`
	CanDelete    bool   `json:"canDelete"`
	CanRename    bool   `json:"canRename"`
	CanShare     bool   `json:"canShare"`
	CreatedAt    int64  `json:"createdAt"`
}

type ResetRequest struct {
	ID        string `json:"id"`
	SpaceID   string `json:"spaceId"`
	CreatedAt int64  `json:"createdAt"`
	Status    string `json:"status"`
	TokenHash string `json:"tokenHash,omitempty"`
	ExpiresAt int64  `json:"expiresAt,omitempty"`
}

type CloudState struct {
	Version       int            `json:"version"`
	Spaces        []Space        `json:"spaces"`
	ResetRequests []ResetRequest `json:"resetRequests,omitempty"`
}

type Session struct {
	SpaceID string
	Expires time.Time
}

type Item struct {
	Name     string `json:"name"`
	Dir      bool   `json:"dir"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
}

type SpaceSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Username    string `json:"username"`
	QuotaBytes  int64  `json:"quotaBytes"`
	UsedBytes   int64  `json:"usedBytes"`
	HasPassword bool   `json:"hasPassword"`
	Admin       bool   `json:"admin"`
	Owner       bool   `json:"owner"`
	CanUpload   bool   `json:"canUpload"`
	CanDelete   bool   `json:"canDelete"`
	CanRename   bool   `json:"canRename"`
	CanShare    bool   `json:"canShare"`
	CreatedAt   int64  `json:"createdAt"`
}

var (
	stateMu   sync.RWMutex
	cloud     = CloudState{Version: 1, Spaces: []Space{}}
	sessionMu sync.Mutex
	sessions  = map[string]Session{}
)

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]interface{}{"ok": false, "error": message})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, value interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	return json.NewDecoder(r.Body).Decode(value)
}

func storageIsMounted() bool {
	file, err := os.Open("/proc/mounts")
	if err != nil {
		return false
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mountPoint := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\134", "\\").Replace(fields[1])
		if mountPoint == rootDir {
			switch fields[2] {
			case "fuseblk", "ntfs", "ext2", "ext3", "ext4", "vfat", "exfat":
				return true
			default:
				return false
			}
		}
	}
	return false
}

func saveStateLocked() error {
	if err := os.MkdirAll(metaDir, 0700); err != nil {
		return err
	}
	tmp := stateFile + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encodeErr := json.NewEncoder(file).Encode(cloud)
	syncErr := file.Sync()
	closeErr := file.Close()
	if encodeErr != nil {
		_ = os.Remove(tmp)
		return encodeErr
	}
	if syncErr != nil {
		_ = os.Remove(tmp)
		return syncErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err := os.Rename(tmp, stateFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func loadState() error {
	if err := os.MkdirAll(metaDir, 0700); err != nil { return err }
	if err := os.MkdirAll(usersDir, 0777); err != nil { return err }
	if err := os.MkdirAll(publicDir, 0777); err != nil { return err }
	data, err := os.ReadFile(stateFile)
	if err != nil { if os.IsNotExist(err) { return nil }; return err }
	var loaded CloudState
	if err := json.Unmarshal(data, &loaded); err != nil { return fmt.Errorf("cannot read cloud state: %w", err) }
	if loaded.Version != 1 && loaded.Version != 2 { return errors.New("unsupported cloud state version") }
	migrating := loaded.Version == 1
	if loaded.Spaces == nil { loaded.Spaces = []Space{} }
	if loaded.ResetRequests == nil { loaded.ResetRequests = []ResetRequest{} }
	hasOwner := false
	for i := range loaded.Spaces { if loaded.Spaces[i].Owner { hasOwner = true } }
	if !hasOwner {
		for i := range loaded.Spaces {
			if loaded.Spaces[i].Admin { loaded.Spaces[i].Owner = true; hasOwner = true; migrating = true; break }
		}
	}
	if migrating {
		for i := range loaded.Spaces {
			if !loaded.Spaces[i].Owner {
				loaded.Spaces[i].CanUpload = true
				loaded.Spaces[i].CanDelete = true
				loaded.Spaces[i].CanRename = true
				loaded.Spaces[i].CanShare = true
			}
		}
		loaded.Version = 2
	}
	stateMu.Lock()
	cloud = loaded
	stateMu.Unlock()
	for _, space := range loaded.Spaces {
		if !space.Owner { if err := os.MkdirAll(spacePath(space.ID), 0777); err != nil { return err } }
	}
	if migrating {
		stateMu.Lock()
		err := saveStateLocked()
		stateMu.Unlock()
		if err != nil { return err }
	}
	return nil
}

func spacePath(id string) string {
	return filepath.Join(usersDir, id)
}

func spaceHome(space Space) string {
	if space.Guest { return publicDir }
	if space.Owner { return rootDir }
	return spacePath(space.ID)
}

func spaceUsage(space Space) (int64, error) {
	if space.Guest { return directoryUsage(publicDir) }
	if !space.Owner { return directoryUsage(spacePath(space.ID)) }
	var used int64
	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != rootDir {
			rel, err := filepath.Rel(rootDir, path)
			if err != nil {
				return err
			}
			first := strings.Split(rel, string(os.PathSeparator))[0]
			if first == "users" || first == ".moaaz-cloud" || first == "public" {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if !info.IsDir() {
			used += info.Size()
		}
		return nil
	})
	return used, err
}

func randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	_, err := rand.Read(value)
	return value, err
}

func newID() (string, error) {
	value, err := randomBytes(12)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func hashPassword(password string, salt []byte) string {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(password))
	sum := mac.Sum(nil)
	for i := 1; i < 12000; i++ {
		mac.Reset()
		mac.Write(sum)
		sum = mac.Sum(nil)
	}
	return base64.RawStdEncoding.EncodeToString(sum)
}

func setPassword(space *Space, password string) error {
	if password == "" {
		space.PasswordSalt = ""
		space.PasswordHash = ""
		return nil
	}
	salt, err := randomBytes(16)
	if err != nil {
		return err
	}
	space.PasswordSalt = base64.RawStdEncoding.EncodeToString(salt)
	space.PasswordHash = hashPassword(password, salt)
	return nil
}

func checkPassword(space Space, password string) bool {
	if space.PasswordHash == "" {
		return password == ""
	}
	salt, err := base64.RawStdEncoding.DecodeString(space.PasswordSalt)
	if err != nil {
		return false
	}
	actual := hashPassword(password, salt)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(space.PasswordHash)) == 1
}

func validUsername(value string) bool {
	if len(value) < 3 || len(value) > 32 {
		return false
	}
	for _, c := range value {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return value != "." && value != ".."
}

func usernameExists(username string) bool {
	for _, space := range cloud.Spaces {
		if strings.EqualFold(space.Username, username) {
			return true
		}
	}
	return false
}

func findSpaceByID(id string) (Space, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, space := range cloud.Spaces {
		if space.ID == id {
			return space, true
		}
	}
	return Space{}, false
}

func findSpaceByUsername(username string) (Space, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, space := range cloud.Spaces {
		if strings.EqualFold(space.Username, username) {
			return space, true
		}
	}
	return Space{}, false
}

func setupDone() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, space := range cloud.Spaces {
		if space.Admin {
			return true
		}
	}
	return false
}

func createSession(w http.ResponseWriter, space Space) error {
	token, err := randomBytes(32)
	if err != nil {
		return err
	}
	value := base64.RawURLEncoding.EncodeToString(token)
	expires := time.Now().Add(sessionHours * time.Hour)
	sessionMu.Lock()
	sessions[value] = Session{SpaceID: space.ID, Expires: expires}
	sessionMu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: "moaaz_session", Value: value, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: sessionHours * 60 * 60,
		Expires: expires,
	})
	return nil
}

func sessionFromRequest(r *http.Request) (Session, bool) {
	cookie, err := r.Cookie("moaaz_session")
	if err != nil || cookie.Value == "" {
		return Session{}, false
	}
	sessionMu.Lock()
	session, ok := sessions[cookie.Value]
	if ok && time.Now().After(session.Expires) {
		delete(sessions, cookie.Value)
		ok = false
	}
	sessionMu.Unlock()
	return session, ok
}

func clearSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("moaaz_session"); err == nil {
		sessionMu.Lock()
		delete(sessions, cookie.Value)
		sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: "moaaz_session", Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

func requireSpace(w http.ResponseWriter, r *http.Request) (Space, bool) {
	session, ok := sessionFromRequest(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "سجّل الدخول أولاً")
		return Space{}, false
	}
	if session.SpaceID == "__guest__" {
		return Space{ID: "__guest__", Name: "ضيف", Guest: true, CanUpload: true, CanDelete: true, CanRename: true, CanShare: true}, true
	}
	space, ok := findSpaceByID(session.SpaceID)
	if !ok {
		clearSession(w, r)
		writeError(w, http.StatusUnauthorized, "انتهت الجلسة، سجّل الدخول من جديد")
		return Space{}, false
	}
	return space, true
}

func requireAdmin(w http.ResponseWriter, r *http.Request) (Space, bool) {
	space, ok := requireSpace(w, r)
	if !ok {
		return Space{}, false
	}
	if !space.Admin {
		writeError(w, http.StatusForbidden, "هذه العملية متاحة للمسؤول فقط")
		return Space{}, false
	}
	return space, true
}

func pathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

func safeUserPath(base, relative string) (string, error) {
	root, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	relative = strings.TrimSpace(strings.ReplaceAll(relative, "\\", "/"))
	if strings.HasPrefix(relative, "/") {
		return "", errors.New("مسار غير صالح")
	}
	clean := filepath.Clean(filepath.FromSlash(relative))
	if clean == "." {
		return root, nil
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", errors.New("المسار خارج المساحة الخاصة")
	}
	target := filepath.Join(root, clean)
	parent, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil {
		return "", err
	}
	if !pathWithin(root, parent) {
		return "", errors.New("المسار خارج المساحة الخاصة")
	}
	if filepath.Clean(base) == filepath.Clean(rootDir) {
		rel, relErr := filepath.Rel(root, target)
		if relErr != nil {
			return "", relErr
		}
		first := strings.Split(rel, string(os.PathSeparator))[0]
		if first == "users" || first == ".moaaz-cloud" {
			return "", errors.New("هذا المسار محجوز للنظام")
		}
	}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("الروابط الرمزية غير مسموح بها")
		}
		real, err := filepath.EvalSymlinks(target)
		if err != nil || !pathWithin(root, real) {
			return "", errors.New("المسار خارج المساحة الخاصة")
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	return target, nil
}

func directoryUsage(dir string) (int64, error) {
	var used int64
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			used += info.Size()
		}
		return nil
	})
	return used, err
}

func diskStats() (map[string]int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(rootDir, &stat); err != nil {
		return nil, err
	}
	blockSize := int64(stat.Bsize)
	total := int64(stat.Blocks) * blockSize
	available := int64(stat.Bavail) * blockSize
	used := total - int64(stat.Bfree)*blockSize
	if used < 0 {
		used = 0
	}
	return map[string]int64{
		"totalBytes": total, "usedBytes": used, "availableBytes": available,
	}, nil
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	_, _ = w.Write(indexHTML)
}

func handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var input struct {
		Name     string `json:"name"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "بيانات الإعداد غير صالحة")
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Username = strings.TrimSpace(input.Username)
	if input.Name == "" || len(input.Name) > 80 || !validUsername(input.Username) || len(input.Password) < 8 || len(input.Password) > 120 {
		writeError(w, http.StatusBadRequest, "اكتب اسمًا صحيحًا، واسم مستخدم من 3 إلى 32 حرفًا، وكلمة مرور من 8 أحرف على الأقل")
		return
	}

	stateMu.Lock()
	defer stateMu.Unlock()
	for _, space := range cloud.Spaces {
		if space.Admin {
			writeError(w, http.StatusConflict, "تم إعداد MOAAZ CLOUD بالفعل")
			return
		}
	}
	id, err := newID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر إنشاء حساب المسؤول")
		return
	}
	space := Space{ID: id, Name: input.Name, Username: input.Username, Admin: true, Owner: true, CanUpload: true, CanDelete: true, CanRename: true, CanShare: true, CreatedAt: time.Now().Unix()}
	if err := setPassword(&space, input.Password); err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر تأمين كلمة المرور")
		return
	}
	if err := os.MkdirAll(rootDir, 0777); err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر الوصول إلى جذر الهارد")
		return
	}
	cloud.Spaces = append(cloud.Spaces, space)
	if err := saveStateLocked(); err != nil {
		cloud.Spaces = cloud.Spaces[:len(cloud.Spaces)-1]
		writeError(w, http.StatusInternalServerError, "تعذر حفظ الإعدادات على الهارد")
		return
	}
	if err := createSession(w, space); err != nil {
		writeError(w, http.StatusInternalServerError, "تم الإعداد لكن تعذر إنشاء الجلسة")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "بيانات الدخول غير صالحة")
		return
	}
	space, ok := findSpaceByUsername(strings.TrimSpace(input.Username))
	if !ok || !checkPassword(space, input.Password) {
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "اسم المستخدم أو كلمة المرور غير صحيحة")
		return
	}
	if err := createSession(w, space); err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر إنشاء جلسة الدخول")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleMe(w http.ResponseWriter, r *http.Request) {
	if !setupDone() {
		writeJSON(w, http.StatusOK, map[string]interface{}{"setupRequired": true})
		return
	}
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	used, err := spaceUsage(space)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر قراءة مساحة المستخدم")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"setupRequired": false, "name": space.Name, "username": space.Username,
		"admin": space.Admin, "owner": space.Owner, "guest": space.Guest,
		"canUpload": space.Admin || space.Owner || space.Guest || space.CanUpload,
		"canDelete": space.Admin || space.Owner || space.Guest || space.CanDelete,
		"canRename": space.Admin || space.Owner || space.Guest || space.CanRename,
		"canShare": space.Admin || space.Owner || space.Guest || space.CanShare,
		"quotaBytes": space.QuotaBytes, "usedBytes": used,
	})
}

func handleStorage(w http.ResponseWriter, r *http.Request) {
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	disk, err := diskStats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر قراءة بيانات الهارد")
		return
	}
	used, err := spaceUsage(space)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر حساب مساحة المستخدم")
		return
	}
	disk["quotaBytes"] = space.QuotaBytes
	disk["spaceUsedBytes"] = used
	writeJSON(w, http.StatusOK, disk)
}

func handleList(w http.ResponseWriter, r *http.Request) {
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	base, baseErr := spaceBase(space, r.URL.Query().Get("scope"))
	if baseErr != nil { writeError(w, http.StatusBadRequest, "نطاق الملفات غير صالح"); return }
	dir, err := safeUserPath(base, r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "المجلد المطلوب غير صالح")
		return
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		writeError(w, http.StatusNotFound, "المجلد غير موجود")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر قراءة المجلد")
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return strings.ToLower(entries[i].Name()) < strings.ToLower(entries[j].Name())
	})
	items := make([]Item, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".moaaz-") || (base == rootDir && (entry.Name() == "users" || entry.Name() == ".moaaz-cloud" || entry.Name() == "public")) {
			continue
		}
		itemInfo, err := entry.Info()
		if err != nil {
			continue
		}
		items = append(items, Item{Name: entry.Name(), Dir: entry.IsDir(), Size: itemInfo.Size(), Modified: itemInfo.ModTime().Unix()})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"path": r.URL.Query().Get("path"), "items": items})
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		writeError(w, http.StatusBadRequest, "طلب رفع غير صالح")
		return
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	base := spaceHome(space)
	scope := ""
	if !space.Guest && !space.Admin && !space.Owner && !space.CanUpload { writeError(w, http.StatusForbidden, "ليس لديك إذن رفع الملفات"); return }
	used, err := spaceUsage(space)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر حساب مساحة المستخدم")
		return
	}
	remaining := maxUploadSize
	if space.QuotaBytes > 0 && scope != "public" {
		remaining = space.QuotaBytes - used
		if remaining < 0 {
			remaining = 0
		}
	}
	storagePath := ""
	uploaded := 0
	for {
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			writeError(w, http.StatusBadRequest, "تعذر قراءة بيانات الرفع")
			return
		}
		field := part.FormName()
		filename := part.FileName()
		if field == "scope" && filename == "" {
			value, readErr := io.ReadAll(io.LimitReader(part, 32)); _ = part.Close()
			if readErr != nil || len(value) > 16 { writeError(w, http.StatusBadRequest, "نطاق الرفع غير صالح"); return }
			scope = string(value)
			base, err = spaceBase(space, scope)
			if err != nil { writeError(w, http.StatusBadRequest, "نطاق الرفع غير صالح"); return }
			if !canSpaceAction(space, "upload") { writeError(w, http.StatusForbidden, "ليس لديك إذن رفع الملفات"); return }
			if scope == "public" { remaining = maxUploadSize }
			continue
		}
		if field == "path" && filename == "" {
			value, readErr := io.ReadAll(io.LimitReader(part, 4097))
			_ = part.Close()
			if readErr != nil || len(value) > 4096 {
				writeError(w, http.StatusBadRequest, "مسار الرفع طويل أو غير صالح")
				return
			}
			storagePath = string(value)
			if _, pathErr := safeUserPath(base, storagePath); pathErr != nil {
				writeError(w, http.StatusBadRequest, "مجلد الرفع غير صالح")
				return
			}
			continue
		}
		if field != "file" || filename == "" {
			_ = part.Close()
			continue
		}
		if _, pathErr := safeUserPath(base, storagePath); pathErr != nil {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "حدد مجلد الرفع أولاً")
			return
		}
		filename = strings.ReplaceAll(filename, "\\", "/")
		name := filepath.Base(filename)
		if name == "." || name == "/" || name == "" {
			_ = part.Close()
			continue
		}
		destination, pathErr := safeUserPath(base, filepath.ToSlash(filepath.Join(storagePath, name)))
		if pathErr != nil {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "اسم الملف غير صالح")
			return
		}
		if _, statErr := os.Lstat(destination); statErr == nil {
			_ = part.Close()
			writeError(w, http.StatusConflict, "يوجد ملف بنفس الاسم: "+name)
			return
		} else if !os.IsNotExist(statErr) {
			_ = part.Close()
			writeError(w, http.StatusInternalServerError, "تعذر تجهيز الملف")
			return
		}
		if remaining <= 0 {
			_ = part.Close()
			writeError(w, http.StatusInsufficientStorage, "وصلت مساحة المستخدم إلى الحد المسموح")
			return
		}
		out, createErr := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0666)
		if createErr != nil {
			_ = part.Close()
			writeError(w, http.StatusInternalServerError, "تعذر إنشاء الملف على الهارد")
			return
		}
		written, copyErr := io.Copy(out, io.LimitReader(part, remaining+1))
		closeErr := out.Close()
		_ = part.Close()
		if copyErr != nil || closeErr != nil || written > remaining {
			_ = os.Remove(destination)
			if written > remaining {
				writeError(w, http.StatusInsufficientStorage, "الملف أكبر من المساحة المتبقية للمستخدم")
			} else {
				writeError(w, http.StatusInternalServerError, "حدث خطأ أثناء كتابة الملف")
			}
			return
		}
		remaining -= written
		uploaded++
	}
	if uploaded == 0 {
		writeError(w, http.StatusBadRequest, "لم يتم إرسال أي ملف")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "uploaded": uploaded})
}

func handleMkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	var input struct {
		Path string `json:"path"`
		Name string `json:"name"`
		Scope string `json:"scope"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "بيانات المجلد غير صالحة")
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\\") || len(name) > 120 {
		writeError(w, http.StatusBadRequest, "اسم المجلد غير صالح")
		return
	}
	if !canSpaceAction(space, "upload") { writeError(w, http.StatusForbidden, "ليس لديك إذن إنشاء مجلدات"); return }
	base, baseErr := spaceBase(space, input.Scope)
	if baseErr != nil { writeError(w, http.StatusBadRequest, "النطاق غير صالح"); return }
	if _, err := safeUserPath(base, input.Path); err != nil { writeError(w, http.StatusBadRequest, "المسار غير صالح"); return }
	target, err := safeUserPath(base, filepath.ToSlash(filepath.Join(input.Path, name)))
	if err != nil {
		writeError(w, http.StatusBadRequest, "المسار غير صالح")
		return
	}
	if err := os.Mkdir(target, 0777); err != nil {
		writeError(w, http.StatusConflict, "تعذر إنشاء المجلد؛ ربما يوجد مجلد بنفس الاسم")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	var input struct {
		Path string `json:"path"`
		Scope string `json:"scope"`
	}
	if err := decodeJSON(w, r, &input); err != nil || strings.TrimSpace(input.Path) == "" {
		writeError(w, http.StatusBadRequest, "لا يمكن حذف جذر المساحة")
		return
	}
	if !canSpaceAction(space, "delete") { writeError(w, http.StatusForbidden, "ليس لديك إذن حذف الملفات"); return }
	base, baseErr := spaceBase(space, input.Scope)
	if baseErr != nil { writeError(w, http.StatusBadRequest, "النطاق غير صالح"); return }
	target, err := safeUserPath(base, input.Path)
	if err != nil || target == base { writeError(w, http.StatusBadRequest, "المسار غير صالح"); return }
	if err := os.RemoveAll(target); err != nil {
		writeError(w, http.StatusInternalServerError, "تعذر حذف العنصر")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	var input struct {
		Path string `json:"path"`
		Name string `json:"name"`
		Scope string `json:"scope"`
	}
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "بيانات إعادة التسمية غير صالحة")
		return
	}
	if !canSpaceAction(space, "rename") { writeError(w, http.StatusForbidden, "ليس لديك إذن إعادة تسمية الملفات"); return }
	base, baseErr := spaceBase(space, input.Scope)
	if baseErr != nil { writeError(w, http.StatusBadRequest, "النطاق غير صالح"); return }
	source, err := safeUserPath(base, input.Path)
	if err != nil || strings.TrimSpace(input.Path) == "" || source == base {
		writeError(w, http.StatusBadRequest, "العنصر المطلوب غير صالح")
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\\") || len(name) > 180 {
		writeError(w, http.StatusBadRequest, "الاسم الجديد غير صالح")
		return
	}
	target, err := safeUserPath(base, filepath.ToSlash(filepath.Join(filepath.Dir(input.Path), name)))
	if err != nil {
		writeError(w, http.StatusBadRequest, "المسار الجديد غير صالح")
		return
	}
	if _, err := os.Lstat(target); err == nil {
		writeError(w, http.StatusConflict, "يوجد عنصر آخر بهذا الاسم")
		return
	} else if !os.IsNotExist(err) {
		writeError(w, http.StatusInternalServerError, "تعذر فحص الاسم الجديد")
		return
	}
	if err := os.Rename(source, target); err != nil {
		writeError(w, http.StatusInternalServerError, "تعذرت إعادة التسمية")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleFile(w http.ResponseWriter, r *http.Request) {
	space, ok := requireSpace(w, r)
	if !ok {
		return
	}
	base, baseErr := spaceBase(space, r.URL.Query().Get("scope"))
	if baseErr != nil { http.NotFound(w, r); return }
	target, err := safeUserPath(base, r.URL.Query().Get("path"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, target)
}

func handleSpaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
		return
	}
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	if r.Method == http.MethodPost {
		var input struct {
			Name     string `json:"name"`
			Username string `json:"username"`
			Password string `json:"password"`
			QuotaMB  int64  `json:"quotaMB"`
		}
		if err := decodeJSON(w, r, &input); err != nil {
			writeError(w, http.StatusBadRequest, "بيانات المستخدم غير صالحة")
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		input.Username = strings.TrimSpace(input.Username)
		if input.Name == "" || len(input.Name) > 80 || !validUsername(input.Username) || len(input.Password) > 120 || input.QuotaMB < 0 || input.QuotaMB > 100000000 {
			writeError(w, http.StatusBadRequest, "راجع الاسم واسم المستخدم والحد الأقصى للمساحة")
			return
		}
		stateMu.Lock()
		if usernameExists(input.Username) {
			stateMu.Unlock()
			writeError(w, http.StatusConflict, "اسم المستخدم مستخدم بالفعل")
			return
		}
		id, err := newID()
		if err != nil {
			stateMu.Unlock()
			writeError(w, http.StatusInternalServerError, "تعذر إنشاء معرف المساحة")
			return
		}
		space := Space{ID: id, Name: input.Name, Username: input.Username, QuotaBytes: input.QuotaMB * 1024 * 1024, CanUpload: true, CanDelete: true, CanRename: true, CanShare: true, CreatedAt: time.Now().Unix()}
		if err := setPassword(&space, input.Password); err != nil {
			stateMu.Unlock()
			writeError(w, http.StatusInternalServerError, "تعذر تأمين كلمة المرور")
			return
		}
		if err := os.MkdirAll(spacePath(id), 0777); err != nil {
			stateMu.Unlock()
			writeError(w, http.StatusInternalServerError, "تعذر إنشاء مجلد المستخدم")
			return
		}
		cloud.Spaces = append(cloud.Spaces, space)
		if err := saveStateLocked(); err != nil {
			cloud.Spaces = cloud.Spaces[:len(cloud.Spaces)-1]
			stateMu.Unlock()
			writeError(w, http.StatusInternalServerError, "تعذر حفظ بيانات المستخدم")
			return
		}
		stateMu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]interface{}{"ok": true})
		return
	}

	stateMu.RLock()
	spaces := append([]Space(nil), cloud.Spaces...)
	stateMu.RUnlock()
	summaries := make([]SpaceSummary, 0, len(spaces))
	for _, space := range spaces {
		used, err := spaceUsage(space)
		if err != nil {
			used = 0
		}
		summaries = append(summaries, SpaceSummary{
			ID: space.ID, Name: space.Name, Username: space.Username,
			QuotaBytes: space.QuotaBytes, UsedBytes: used,
			HasPassword: space.PasswordHash != "", Admin: space.Admin, Owner: space.Owner,
			CanUpload: space.Admin || space.Owner || space.CanUpload,
			CanDelete: space.Admin || space.Owner || space.CanDelete,
			CanRename: space.Admin || space.Owner || space.CanRename,
			CanShare: space.Admin || space.Owner || space.CanShare,
			CreatedAt: space.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"spaces": summaries})
}

func handleUpdateSpace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if _, ok := requireAdmin(w, r); !ok {
		return
	}
	var input struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		QuotaMB     int64  `json:"quotaMB"`
		SetPassword bool   `json:"setPassword"`
		Password    string `json:"password"`
	}
	if err := decodeJSON(w, r, &input); err != nil || input.QuotaMB < 0 || input.QuotaMB > 100000000 || len(input.Password) > 120 {
		writeError(w, http.StatusBadRequest, "بيانات التعديل غير صالحة")
		return
	}
	stateMu.Lock()
	index := -1
	for i := range cloud.Spaces {
		if cloud.Spaces[i].ID == input.ID {
			index = i
			break
		}
	}
	if index < 0 {
		stateMu.Unlock()
		writeError(w, http.StatusNotFound, "المستخدم غير موجود")
		return
	}
	old := cloud.Spaces[index]
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || len(input.Name) > 80 {
		stateMu.Unlock()
		writeError(w, http.StatusBadRequest, "اسم المساحة غير صالح")
		return
	}
	cloud.Spaces[index].Name = input.Name
	cloud.Spaces[index].QuotaBytes = input.QuotaMB * 1024 * 1024
	if input.SetPassword {
		if err := setPassword(&cloud.Spaces[index], input.Password); err != nil {
			cloud.Spaces[index] = old
			stateMu.Unlock()
			writeError(w, http.StatusInternalServerError, "تعذر تحديث كلمة المرور")
			return
		}
	}
	if err := saveStateLocked(); err != nil {
		cloud.Spaces[index] = old
		stateMu.Unlock()
		writeError(w, http.StatusInternalServerError, "تعذر حفظ التعديلات")
		return
	}
	stateMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	clearSession(w, r)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func main() {
	if !storageIsMounted() {
		fmt.Println("MOAAZ CLOUD stopped: storage is not mounted at", rootDir)
		return
	}
	if err := loadState(); err != nil {
		fmt.Println("MOAAZ CLOUD storage error:", err.Error())
		return
	}

	http.HandleFunc("/", handleIndex)
	http.HandleFunc("/api/setup", handleSetup)
	http.HandleFunc("/api/login", handleLogin)
	http.HandleFunc("/api/logout", handleLogout)
	http.HandleFunc("/api/me", handleMe)
	http.HandleFunc("/api/storage", handleStorage)
	http.HandleFunc("/api/list", handleList)
	http.HandleFunc("/api/upload", handleUpload)
	http.HandleFunc("/api/mkdir", handleMkdir)
	http.HandleFunc("/api/delete", handleDelete)
	http.HandleFunc("/api/rename", handleRename)
	http.HandleFunc("/api/file", handleFile)
	http.HandleFunc("/api/spaces", handleSpaces)
	http.HandleFunc("/api/spaces/update", handleUpdateSpace)

	server := &http.Server{
		Addr:              ":8080",
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	fmt.Println("MOAAZ CLOUD listening on :8080; storage:", rootDir)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Println("MOAAZ CLOUD server error:", err.Error())
	}
}
