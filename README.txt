NEXCLOUD — redesigned interface

Files:
- main.go   Go HTTP server (unchanged API)
- index.html Redesigned responsive Arabic RTL interface
- go.mod    Minimal Go module declaration

Storage path configured in main.go:
/mnt/usb2_1

HTTP port:
8080

The interface uses the existing API endpoints:
/api/list, /api/upload, /api/mkdir, /api/delete, /api/file

Build from Windows PowerShell in this folder:
$env:GOOS="linux"
$env:GOARCH="mips"
$env:GOMIPS="softfloat"
$env:CGO_ENABLED="0"
$env:GOMAXPROCS="1"
go build -p=1 -trimpath -ldflags="-s -w" -o nexcloud .

Important: NEXCLOUD currently has no login/password layer. Keep port 8080
inside a trusted local network; do not expose it directly to the internet.
