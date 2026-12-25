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
		r.Body = http.MaxBytesReader(w, r.Body, 1024*1024*1024)
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			http.Error(w, "upload too large or invalid", http.StatusBadRequest)
			return
		}
		_, err := safePath(r.FormValue("path"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		files := r.MultipartForm.File["file"]
		if len(files) == 0 {
			http.Error(w, "file missing", http.StatusBadRequest)
			return
		}
		for _, header := range files {
			name := filepath.Base(header.Filename)
			if name == "." || name == string(os.PathSeparator) || name == "" {
				continue
			}
			dst, err := safePath(strings.TrimPrefix(filepath.Join(r.FormValue("path"), name), "./"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			src, err := header.Open()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, err := os.Create(dst)
			if err != nil {
				src.Close()
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, copyErr := io.Copy(out, src)
			closeErr := out.Close()
			src.Close()
			if copyErr != nil || closeErr != nil {
				http.Error(w, "write failed", http.StatusInternalServerError)
				return
			}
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
