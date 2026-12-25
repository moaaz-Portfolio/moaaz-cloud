MOAAZ CLOUD
===========

MOAAZ CLOUD is a lightweight, self-hosted file server for the ZTE router USB storage.

Features
--------
- Arabic RTL dashboard with a dark and gold interface.
- First-run administrator setup and password-protected login.
- Separate private directory for every standard user.
- Optional password on each user account.
- Per-user storage quota, enforced during uploads.
- Disk capacity and user-space usage display.
- File upload, download, preview, rename, delete, and folder creation.
- Standard-user file operations are scoped to that user's directory.
- The administrator can still see existing files in the USB root; reserved
  system metadata and the private users directory are hidden from the file view.
- Configuration is stored on the mounted USB drive at .moaaz-cloud/state.json.

Router target
-------------
- Go 1.19.13
- GOOS=linux
- GOARCH=mips
- GOMIPS=softfloat (MIPS big-endian)
- CGO_ENABLED=0
- HTTP port 8080
- Storage mount: /mnt/usb2_1

Build
-----
The GitHub Actions workflow .github/workflows/build-mips.yml builds and verifies
the MIPS ELF binary. Download the moaaz-cloud-mips artifact from the successful
workflow run.

Manual build from the repository directory:

  GOOS=linux GOARCH=mips GOMIPS=softfloat CGO_ENABLED=0 GOMAXPROCS=1 \
    go build -p 1 -trimpath -ldflags="-s -w" -o moaaz-cloud-mips .

First start
-----------
Mount the USB drive at /mnt/usb2_1 using a writable NTFS/FUSE mount.
Start the binary as a background process. Open http://ROUTER-LAN-IP:8080.
On first visit, create the administrator name, username, and password.
Then sign in and create individual user spaces from "مساحات المستخدمين".

Security notes
--------------
Keep port 8080 on the trusted local network. Do not forward it to the public
internet. Passwords are stored as salted iterative HMAC-SHA256 digests.
Sessions are held in memory and expire after 12 hours. Restarting the server
signs all users out. User files are isolated by server-side path checks.
