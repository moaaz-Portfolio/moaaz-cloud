package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// ضع هنا مسار الهارد المركّب على الراوتر.
//go:embed index.html
var indexHTML []byte

const rootDir = "/mnt/usb2_1"

type Item struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
}

func jsonReply(w http.ResponseWriter, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func safePath(name string) (string, error) {
	root, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}

	name = strings.TrimSpace(name)
	name = strings.TrimLeft(name, "/\\")
	clean := filepath.Clean(name)
	if clean == "." {
		clean = ""
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", errors.New("invalid path")
	}

	target := filepath.Join(rootReal, clean)
	check := target
	if _, err := os.Lstat(target); err != nil {
		check = filepath.Dir(target)
	}
	real, err := filepath.EvalSymlinks(check)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(rootReal, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("path outside storage")
	}
	return target, nil
}

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	http.HandleFunc("/api/list", func(w http.ResponseWriter, r *http.Request) {
		dir, err := safePath(r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		items := make([]Item, 0, len(entries))
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			items = append(items, Item{Name: entry.Name(), Dir: entry.IsDir(), Size: info.Size()})
		}
		jsonReply(w, map[string]interface{}{"path": r.URL.Query().Get("path"), "items": items})
	})

	http.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		// Stream the multipart request directly to the USB disk. Do not use
		// ParseMultipartForm: it spills large uploads into the router's tiny /tmp.
		r.Body = http.MaxBytesReader(w, r.Body, 1024*1024*1024)
		mediaType := r.Header.Get("Content-Type")
		_, params, err := mime.ParseMediaType(mediaType)
		if err != nil || !strings.HasPrefix(params["boundary"], "") || params["boundary"] == "" {
			http.Error(w, "invalid multipart request", http.StatusBadRequest)
			return
		}
		reader := multipart.NewReader(r.Body, params["boundary"])
		storagePath := ""
		uploaded := 0
		for {
			part, nextErr := reader.NextPart()
			if nextErr == io.EOF {
				break
			}
			if nextErr != nil {
				http.Error(w, "invalid upload stream", http.StatusBadRequest)
				return
			}
			field := part.FormName()
			filename := part.FileName()
			if field == "path" && filename == "" {
				value, readErr := io.ReadAll(io.LimitReader(part, 4097))
				part.Close()
				if readErr != nil || len(value) > 4096 {
					http.Error(w, "invalid destination path", http.StatusBadRequest)
					return
				}
				storagePath = string(value)
				if _, pathErr := safePath(storagePath); pathErr != nil {
					http.Error(w, pathErr.Error(), http.StatusBadRequest)
					return
				}
				continue
			}
			if field != "file" || filename == "" {
				part.Close()
				continue
			}
			if uploaded == 0 {
				if _, pathErr := safePath(storagePath); pathErr != nil {
					part.Close()
					http.Error(w, "destination path missing or invalid", http.StatusBadRequest)
					return
				}
			}
			filename = strings.ReplaceAll(filename, "\\", "/")
			name := filepath.Base(filename)
			if name == "." || name == "/" || name == "" {
				part.Close()
				continue
			}
			dst, pathErr := safePath(strings.TrimPrefix(filepath.Join(storagePath, name), "./"))
			if pathErr != nil {
				part.Close()
				http.Error(w, pathErr.Error(), http.StatusBadRequest)
				return
			}
			out, createErr := os.Create(dst)
			if createErr != nil {
				part.Close()
				http.Error(w, createErr.Error(), http.StatusInternalServerError)
				return
			}
			_, copyErr := io.Copy(out, part)
			closeErr := out.Close()
			part.Close()
			if copyErr != nil || closeErr != nil {
				_ = os.Remove(dst)
				http.Error(w, "write failed", http.StatusInternalServerError)
				return
			}
			uploaded++
		}
		if uploaded == 0 {
			http.Error(w, "file missing", http.StatusBadRequest)
			return
		}
		jsonReply(w, map[string]bool{"ok": true})
	})
	http.HandleFunc("/api/mkdir", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var input struct {
			Path string `json:"path"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		name := filepath.Base(strings.TrimSpace(input.Name))
		if name == "" || name == "." || name == ".." {
			http.Error(w, "invalid folder name", http.StatusBadRequest)
			return
		}
		parent, err := safePath(input.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := os.Mkdir(filepath.Join(parent, name), 0777); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		jsonReply(w, map[string]bool{"ok": true})
	})

	http.HandleFunc("/api/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var input struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(input.Path) == "" {
			http.Error(w, "cannot delete storage root", http.StatusBadRequest)
			return
		}
		target, err := safePath(input.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := os.RemoveAll(target); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jsonReply(w, map[string]bool{"ok": true})
	})

	http.HandleFunc("/api/file", func(w http.ResponseWriter, r *http.Request) {
		target, err := safePath(r.URL.Query().Get("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		info, err := os.Stat(target)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, target)
	})

	println("NEXCLOUD listening on :8080; storage:", rootDir)
	if err := http.ListenAndServe(":8080", nil); err != nil {
		println("server error:", err.Error())
	}
}
