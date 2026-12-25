package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func spaceBase(space Space, scope string) (string, error) {
	if space.Guest { return publicDir, nil }
	switch scope {
	case "", "private":
		return spaceHome(space), nil
	case "public":
		return publicDir, nil
	default:
		return "", errors.New("invalid storage scope")
	}
}

func canSpaceAction(space Space, action string) bool {
	if space.Guest || space.Admin || space.Owner { return true }
	switch action {
	case "upload": return space.CanUpload
	case "delete": return space.CanDelete
	case "rename": return space.CanRename
	case "share": return space.CanShare
	default: return false
	}
}

func handleAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { writeError(w, http.StatusMethodNotAllowed, "GET required"); return }
	stateMu.RLock()
	spaces := append([]Space(nil), cloud.Spaces...)
	stateMu.RUnlock()
	accounts := make([]map[string]interface{}, 0, len(spaces))
	for _, space := range spaces {
		accounts = append(accounts, map[string]interface{}{
			"id": space.ID, "name": space.Name, "username": space.Username,
			"admin": space.Admin, "owner": space.Owner, "hasPassword": space.PasswordHash != "",
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"accounts": accounts, "setupRequired": len(accounts) == 0})
}

func handleGuest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	if !setupDone() { writeError(w, http.StatusConflict, "يجب إعداد حساب المالك أولاً"); return }
	guest := Space{ID: "__guest__", Name: "ضيف", Guest: true, CanUpload: true, CanDelete: true, CanRename: true, CanShare: true}
	if err := createSession(w, guest); err != nil { writeError(w, http.StatusInternalServerError, "تعذر فتح وضع الضيف"); return }
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleResetRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	var input struct { Username string `json:"username"` }
	if err := decodeJSON(w, r, &input); err != nil { writeError(w, http.StatusBadRequest, "طلب غير صالح"); return }
	space, found := findSpaceByUsername(strings.TrimSpace(input.Username))
	if found {
		stateMu.Lock()
		pending := false
		for _, req := range cloud.ResetRequests {
			if req.SpaceID == space.ID && req.Status == "pending" { pending = true; break }
		}
		if !pending {
			id, err := newID()
			if err == nil {
				cloud.ResetRequests = append(cloud.ResetRequests, ResetRequest{ID: id, SpaceID: space.ID, CreatedAt: time.Now().Unix(), Status: "pending"})
				if saveErr := saveStateLocked(); saveErr != nil {
					cloud.ResetRequests = cloud.ResetRequests[:len(cloud.ResetRequests)-1]
				}
			}
		}
		stateMu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": "لو الحساب موجود، هيظهر طلب الاستعادة عند المسؤول."})
}

func handleResetRequests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { writeError(w, http.StatusMethodNotAllowed, "GET required"); return }
	if _, ok := requireAdmin(w, r); !ok { return }
	stateMu.RLock()
	requests := append([]ResetRequest(nil), cloud.ResetRequests...)
	spaces := append([]Space(nil), cloud.Spaces...)
	stateMu.RUnlock()
	out := make([]map[string]interface{}, 0)
	for _, req := range requests {
		if req.Status != "pending" && req.Status != "approved" { continue }
		for _, space := range spaces {
			if space.ID == req.SpaceID {
				out = append(out, map[string]interface{}{"id": req.ID, "name": space.Name, "username": space.Username, "createdAt": req.CreatedAt, "status": req.Status, "expiresAt": req.ExpiresAt})
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"requests": out})
}

func handleResetDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	if _, ok := requireAdmin(w, r); !ok { return }
	var input struct {
		ID string `json:"id"`
		Approve bool `json:"approve"`
	}
	if err := decodeJSON(w, r, &input); err != nil { writeError(w, http.StatusBadRequest, "طلب غير صالح"); return }
	stateMu.Lock()
	index := -1
	for i := range cloud.ResetRequests {
		if cloud.ResetRequests[i].ID == input.ID && cloud.ResetRequests[i].Status == "pending" { index = i; break }
	}
	if index < 0 { stateMu.Unlock(); writeError(w, http.StatusNotFound, "طلب الاستعادة غير موجود أو تمت معالجته"); return }
	var token string
	if input.Approve {
		raw, err := randomBytes(12)
		if err != nil { stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر إنشاء رمز الاستعادة"); return }
		token = hex.EncodeToString(raw)
		sum := sha256.Sum256([]byte(token))
		cloud.ResetRequests[index].TokenHash = hex.EncodeToString(sum[:])
		cloud.ResetRequests[index].ExpiresAt = time.Now().Add(30 * time.Minute).Unix()
		cloud.ResetRequests[index].Status = "approved"
	} else {
		cloud.ResetRequests[index].Status = "rejected"
	}
	if err := saveStateLocked(); err != nil { stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر حفظ القرار"); return }
	stateMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "token": token})
}

func handlePasswordReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	var input struct {
		Username string `json:"username"`
		Token string `json:"token"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &input); err != nil || len(input.Password) < 8 || len(input.Password) > 120 || len(input.Token) < 16 || len(input.Token) > 64 {
		writeError(w, http.StatusBadRequest, "اكتب رمز الاستعادة وكلمة مرور جديدة من 8 أحرف على الأقل"); return
	}
	sum := sha256.Sum256([]byte(input.Token))
	hash := hex.EncodeToString(sum[:])
	stateMu.Lock()
	spaceIndex, requestIndex := -1, -1
	for i := range cloud.Spaces {
		if strings.EqualFold(cloud.Spaces[i].Username, strings.TrimSpace(input.Username)) { spaceIndex = i; break }
	}
	if spaceIndex >= 0 {
		for i := range cloud.ResetRequests {
			req := cloud.ResetRequests[i]
			if req.SpaceID == cloud.Spaces[spaceIndex].ID && req.Status == "approved" && req.ExpiresAt >= time.Now().Unix() && subtle.ConstantTimeCompare([]byte(req.TokenHash), []byte(hash)) == 1 {
				requestIndex = i; break
			}
		}
	}
	if spaceIndex < 0 || requestIndex < 0 { stateMu.Unlock(); writeError(w, http.StatusUnauthorized, "رمز الاستعادة غير صحيح أو انتهت صلاحيته"); return }
	oldSpace := cloud.Spaces[spaceIndex]
	if err := setPassword(&cloud.Spaces[spaceIndex], input.Password); err != nil {
		cloud.Spaces[spaceIndex] = oldSpace; stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر تحديث كلمة المرور"); return
	}
	cloud.ResetRequests[requestIndex].Status = "completed"
	cloud.ResetRequests[requestIndex].TokenHash = ""
	if err := saveStateLocked(); err != nil {
		cloud.Spaces[spaceIndex] = oldSpace
		cloud.ResetRequests[requestIndex].Status = "approved"
		stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر حفظ كلمة المرور الجديدة"); return
	}
	stateMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleSpaceManage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	actor, ok := requireAdmin(w, r); if !ok { return }
	var input struct {
		ID string `json:"id"`
		Name string `json:"name"`
		Username string `json:"username"`
		QuotaMB int64 `json:"quotaMB"`
		Admin bool `json:"admin"`
		ChangePassword bool `json:"changePassword"`
		Password string `json:"password"`
		CanUpload bool `json:"canUpload"`
		CanDelete bool `json:"canDelete"`
		CanRename bool `json:"canRename"`
		CanShare bool `json:"canShare"`
	}
	if err := decodeJSON(w, r, &input); err != nil || input.QuotaMB < 0 || input.QuotaMB > 100000000 || len(input.Password) > 120 {
		writeError(w, http.StatusBadRequest, "بيانات الحساب غير صالحة"); return
	}
	input.Name, input.Username = strings.TrimSpace(input.Name), strings.TrimSpace(input.Username)
	if input.Name == "" || len(input.Name) > 80 || !validUsername(input.Username) { writeError(w, http.StatusBadRequest, "راجع الاسم واسم المستخدم"); return }
	stateMu.Lock()
	index := -1
	for i := range cloud.Spaces {
		if cloud.Spaces[i].ID == input.ID { index = i; continue }
		if strings.EqualFold(cloud.Spaces[i].Username, input.Username) { stateMu.Unlock(); writeError(w, http.StatusConflict, "اسم المستخدم مستخدم بالفعل"); return }
	}
	if index < 0 { stateMu.Unlock(); writeError(w, http.StatusNotFound, "الحساب غير موجود"); return }
	old := cloud.Spaces[index]
	if old.Owner && !actor.Owner { stateMu.Unlock(); writeError(w, http.StatusForbidden, "حساب المالك الأساسي محمي"); return }
	cloud.Spaces[index].Name = input.Name
	cloud.Spaces[index].Username = input.Username
	cloud.Spaces[index].QuotaBytes = input.QuotaMB * 1024 * 1024
	if !old.Owner {
		cloud.Spaces[index].Admin = input.Admin
		cloud.Spaces[index].CanUpload = input.CanUpload
		cloud.Spaces[index].CanDelete = input.CanDelete
		cloud.Spaces[index].CanRename = input.CanRename
		cloud.Spaces[index].CanShare = input.CanShare
	} else { cloud.Spaces[index].Admin = true }
	if input.ChangePassword {
		if err := setPassword(&cloud.Spaces[index], input.Password); err != nil { cloud.Spaces[index] = old; stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر تحديث كلمة المرور"); return }
	}
	if err := saveStateLocked(); err != nil { cloud.Spaces[index] = old; stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر حفظ التعديلات"); return }
	stateMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func handleSpaceDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	if _, ok := requireAdmin(w, r); !ok { return }
	var input struct { ID string `json:"id"` }
	if err := decodeJSON(w, r, &input); err != nil { writeError(w, http.StatusBadRequest, "طلب حذف غير صالح"); return }
	stateMu.Lock()
	index := -1
	for i := range cloud.Spaces { if cloud.Spaces[i].ID == input.ID { index = i; break } }
	if index < 0 { stateMu.Unlock(); writeError(w, http.StatusNotFound, "الحساب غير موجود"); return }
	target := cloud.Spaces[index]
	if target.Owner || target.Admin { stateMu.Unlock(); writeError(w, http.StatusConflict, "ألغِ صفة المسؤول أولاً قبل حذف الحساب؛ حساب المالك لا يمكن حذفه"); return }
	tombID, err := newID()
	if err != nil { stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر تجهيز الحذف"); return }
	source, tomb := spacePath(target.ID), filepath.Join(metaDir, "deleted-"+tombID)
	moved := false
	if _, statErr := os.Stat(source); statErr == nil {
		if err := os.Rename(source, tomb); err != nil { stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر نقل ملفات المستخدم للحذف"); return }
		moved = true
	}
	oldSpaces := append([]Space(nil), cloud.Spaces...)
	cloud.Spaces = append(cloud.Spaces[:index], cloud.Spaces[index+1:]...)
	if err := saveStateLocked(); err != nil {
		cloud.Spaces = oldSpaces
		if moved { _ = os.Rename(tomb, source) }
		stateMu.Unlock(); writeError(w, http.StatusInternalServerError, "تعذر حفظ حذف الحساب"); return
	}
	stateMu.Unlock()
	if moved { _ = os.RemoveAll(tomb) }
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "deletedFiles": moved})
}

func handleAdminSpaceList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { writeError(w, http.StatusMethodNotAllowed, "GET required"); return }
	if _, ok := requireAdmin(w, r); !ok { return }
	space, ok := findSpaceByID(r.URL.Query().Get("id"))
	if !ok { writeError(w, http.StatusNotFound, "الحساب غير موجود"); return }
	base := spaceHome(space)
	dir, err := safeUserPath(base, r.URL.Query().Get("path"))
	if err != nil { writeError(w, http.StatusBadRequest, "المسار غير صالح"); return }
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() { writeError(w, http.StatusNotFound, "المجلد غير موجود"); return }
	entries, err := os.ReadDir(dir)
	if err != nil { writeError(w, http.StatusInternalServerError, "تعذر قراءة الملفات"); return }
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() { return entries[i].IsDir() }
		return strings.ToLower(entries[i].Name()) < strings.ToLower(entries[j].Name())
	})
	items := make([]Item, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".moaaz-") || (space.Owner && (entry.Name() == "users" || entry.Name() == ".moaaz-cloud" || entry.Name() == "public")) { continue }
		item, err := entry.Info()
		if err == nil { items = append(items, Item{Name: entry.Name(), Dir: entry.IsDir(), Size: item.Size(), Modified: item.ModTime().Unix()}) }
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": items, "path": r.URL.Query().Get("path")})
}

func handleAdminSpaceFile(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireAdmin(w, r); !ok { return }
	space, ok := findSpaceByID(r.URL.Query().Get("id"))
	if !ok { http.NotFound(w, r); return }
	target, err := safeUserPath(spaceHome(space), r.URL.Query().Get("path"))
	if err != nil { http.NotFound(w, r); return }
	info, err := os.Stat(target)
	if err != nil || info.IsDir() { http.NotFound(w, r); return }
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, target)
}

func copyEntry(source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil { return err }
	if info.Mode()&os.ModeSymlink != 0 { return errors.New("symbolic links are not allowed") }
	if info.IsDir() {
		if err := os.Mkdir(destination, 0777); err != nil { return err }
		entries, err := os.ReadDir(source); if err != nil { return err }
		for _, entry := range entries {
			if err := copyEntry(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil { return err }
		}
		return nil
	}
	in, err := os.Open(source); if err != nil { return err }; defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0666); if err != nil { return err }
	_, copyErr := io.Copy(out, in); closeErr := out.Close()
	if copyErr != nil { _ = os.Remove(destination); return copyErr }
	if closeErr != nil { _ = os.Remove(destination); return closeErr }
	return nil
}

func handlePublicCopy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { writeError(w, http.StatusMethodNotAllowed, "POST required"); return }
	space, ok := requireSpace(w, r); if !ok { return }
	if !canSpaceAction(space, "share") { writeError(w, http.StatusForbidden, "ليس لديك إذن نسخ الملفات إلى المساحة العامة"); return }
	var input struct {
		Path string `json:"path"`
		Destination string `json:"destination"`
	}
	if err := decodeJSON(w, r, &input); err != nil || strings.TrimSpace(input.Path) == "" { writeError(w, http.StatusBadRequest, "حدد الملف أو المجلد المراد نسخه"); return }
	source, err := safeUserPath(spaceHome(space), input.Path)
	if err != nil || source == spaceHome(space) { writeError(w, http.StatusBadRequest, "المصدر غير صالح"); return }
	destinationDir, err := safeUserPath(publicDir, input.Destination)
	if err != nil { writeError(w, http.StatusBadRequest, "مجلد الوجهة غير صالح"); return }
	if info, err := os.Stat(destinationDir); err != nil || !info.IsDir() { writeError(w, http.StatusNotFound, "مجلد الوجهة غير موجود"); return }
	destination := filepath.Join(destinationDir, filepath.Base(source))
	if _, err := os.Lstat(destination); err == nil { writeError(w, http.StatusConflict, "يوجد عنصر بنفس الاسم في المساحة العامة"); return }
	if err := copyEntry(source, destination); err != nil { _ = os.RemoveAll(destination); writeError(w, http.StatusInternalServerError, "تعذر نسخ العنصر إلى المساحة العامة"); return }
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func init() {
	http.HandleFunc("/api/accounts", handleAccounts)
	http.HandleFunc("/api/guest", handleGuest)
	http.HandleFunc("/api/reset/request", handleResetRequest)
	http.HandleFunc("/api/reset/requests", handleResetRequests)
	http.HandleFunc("/api/reset/decision", handleResetDecision)
	http.HandleFunc("/api/reset/password", handlePasswordReset)
	http.HandleFunc("/api/spaces/manage", handleSpaceManage)
	http.HandleFunc("/api/spaces/delete", handleSpaceDelete)
	http.HandleFunc("/api/admin/space/list", handleAdminSpaceList)
	http.HandleFunc("/api/admin/space/file", handleAdminSpaceFile)
	http.HandleFunc("/api/public/copy", handlePublicCopy)
}
