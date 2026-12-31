#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd "$(dirname "$0")" && pwd)
if ! test -s "$project_dir/linux/smartdns-domains.txt" ||
   ! cmp -s "$project_dir/linux/smartdns-domains.txt" "$project_dir/windows/bridge/smartdns-domains.txt"; then
  echo 'Missing or inconsistent Smart DNS lists for Linux and Windows' >&2
  exit 1
fi
mkdir -p "$project_dir/dist" "$project_dir/windows/setup/payload"

(
  cd "$project_dir/windows/bridge"
  go test -race ./...
)
(
  cd "$project_dir/windows/setup"
  go test ./...
)
for go_arch in amd64 arm64; do
  case "$go_arch" in
    amd64) package_arch=x64 ;;
    arm64) package_arch=ARM64 ;;
  esac
  (
    cd "$project_dir/windows/bridge"
    GOOS=windows GOARCH="$go_arch" CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w -H windowsgui' \
      -o "$project_dir/windows/setup/payload/privetdns-bridge.exe" .
  )
  cp "$project_dir/windows/bridge/smartdns-domains.txt" "$project_dir/windows/setup/payload/smartdns-domains.txt"
  (
    cd "$project_dir/windows/setup"
    go run github.com/akavel/rsrc@v0.10.2 -arch "$go_arch" \
      -ico PrivetDNS-Setup.ico -manifest PrivetDNS-Setup.exe.manifest -o rsrc_windows.syso
    GOOS=windows GOARCH="$go_arch" CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w -H windowsgui' \
      -o "$project_dir/dist/PrivetDNS-Setup-Windows-$package_arch.exe" .
  )
done
# Keep the former filename for existing build consumers.
cp "$project_dir/dist/PrivetDNS-Setup-Windows-x64.exe" "$project_dir/dist/PrivetDNS-Connect-Windows-x64.exe"
(
  cd "$project_dir/linux"
  go test ./...
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' \
    -o "$project_dir/dist/PrivetDNS-Connect" .
)
cp "$project_dir/linux/ui/Inter-LICENSE.txt" "$project_dir/dist/Inter-LICENSE.txt"
cp "$project_dir/linux/README.md" "$project_dir/dist/README-Linux.md"
(
  cd "$project_dir/dist"
  python3 -m zipfile -c PrivetDNS-Connect-Arch-x64.zip PrivetDNS-Connect README-Linux.md Inter-LICENSE.txt
  sha256sum PrivetDNS-Setup-Windows-x64.exe PrivetDNS-Setup-Windows-ARM64.exe \
    PrivetDNS-Connect-Windows-x64.exe PrivetDNS-Connect-Arch-x64.zip | tee SHA256SUMS
)
