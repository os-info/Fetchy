#!/usr/bin/env bash
#
# build-release.sh — Cross-compile Fetchy for all supported platforms,
# generate SHA256 checksums, and package release archives.
#
# Usage:
#   ./scripts/build-release.sh                  # build 1.0.0
#   ./scripts/build-release.sh --version 1.2.0  # build tagged release
#
set -euo pipefail

# SECURITY: Use absolute paths for system utilities (M16 — MEDIUM).
MKDIR="/bin/mkdir"
DATE="/bin/date"
SHA256SUM="/usr/bin/sha256sum"
TAR="/bin/tar"

BINARY="fetchy"
MODULE="$(awk '/^module /{print $2; exit}' go.mod)"
DIST_DIR="dist"
VERSION="1.4.4"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version|-v)
            VERSION="$2"
            shift 2
            ;;
        --output|-o)
            DIST_DIR="$2"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [--version VERSION] [--output DIR]"
            echo ""
            echo "Options:"
            echo "  --version, -v   Version string (default: 1.0.0)"
            echo "  --output, -o    Output directory (default: dist)"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

[[ "$VERSION" =~ ^[A-Za-z0-9._+-]+$ ]] || { echo "invalid VERSION"; exit 1; }

# Determine version info
GIT_COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME=$($DATE -u '+%Y-%m-%dT%H:%M:%SZ')

LDFLAGS="-X ${MODULE}/pkg/version.Version=${VERSION}"
LDFLAGS="${LDFLAGS} -X ${MODULE}/pkg/version.GitCommit=${GIT_COMMIT}"
LDFLAGS="${LDFLAGS} -X ${MODULE}/pkg/version.BuildTime=${BUILD_TIME}"
LDFLAGS="${LDFLAGS} -s -w"

# All supported platforms
PLATFORMS=(
    "linux/amd64"
    "linux/arm64"
    "darwin/amd64"
    "darwin/arm64"
    "windows/amd64"
    "windows/arm64"
)

echo "========================================="
echo "  Fetchy Release Build"
echo "========================================="
echo "  Version:  ${VERSION}"
echo "  Commit:   ${GIT_COMMIT}"
echo "  Time:     ${BUILD_TIME}"
echo "  Output:   ${DIST_DIR}/"
echo "========================================="
echo ""

# Clean and create output directory
rm -rf "${DIST_DIR}"
$MKDIR -p "${DIST_DIR}"

# Build for each platform
FAILED=0
for platform in "${PLATFORMS[@]}"; do
    os="${platform%%/*}"
    arch="${platform##*/}"
    ext=""
    if [ "$os" = "windows" ]; then
        ext=".exe"
    fi

    output_name="${BINARY}-${os}-${arch}${ext}"
    output_path="${DIST_DIR}/${output_name}"

    echo -n "  Building ${output_name}... "

    if GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
        go build -ldflags "${LDFLAGS}" -o "${output_path}" ./cmd/fetchy 2>/dev/null; then
        size=$(stat -c%s "$output_path" 2>/dev/null || stat -f%z "$output_path" 2>/dev/null)
        size_mb=$(echo "scale=1; $size / 1048576" | bc 2>/dev/null || echo "?")
        echo "OK (${size_mb} MB)"
    else
        echo "FAILED"
        FAILED=$((FAILED + 1))
    fi
done

echo ""

if [ "$FAILED" -gt 0 ]; then
    echo "WARNING: ${FAILED} platform(s) failed to build" >&2
fi

# Generate SHA256 checksums
echo "Generating checksums..."
(
    cd "${DIST_DIR}"
    $SHA256SUM ${BINARY}-* > sha256sums.txt 2>/dev/null || {
        # macOS fallback: shasum -a 256
        shasum -a 256 ${BINARY}-* > sha256sums.txt
    }
)
echo "  ${DIST_DIR}/sha256sums.txt"

# Create compressed archives for each binary
echo ""
echo "Creating archives..."
for platform in "${PLATFORMS[@]}"; do
    os="${platform%%/*}"
    arch="${platform##*/}"
    ext=""
    if [ "$os" = "windows" ]; then
        ext=".exe"
    fi

    binary_name="${BINARY}-${os}-${arch}${ext}"
    binary_path="${DIST_DIR}/${binary_name}"

    if [ ! -f "$binary_path" ]; then
        continue
    fi

    if [ "$os" = "windows" ]; then
        # ZIP for Windows
        archive_name="${BINARY}-${VERSION}-${os}-${arch}.zip"
        (cd "${DIST_DIR}" && zip -q "${archive_name}" "${binary_name}" 2>/dev/null) || true
    else
        # tar.gz for Unix
        archive_name="${BINARY}-${VERSION}-${os}-${arch}.tar.gz"
        $TAR -czf "${DIST_DIR}/${archive_name}" -C "${DIST_DIR}" "${binary_name}" 2>/dev/null || true
    fi

    if [ -f "${DIST_DIR}/${archive_name}" ]; then
        echo "  ${DIST_DIR}/${archive_name}"
    fi
done

echo ""
echo "========================================="
echo "  Release build complete"
echo "========================================="
echo ""
echo "Files in ${DIST_DIR}/:"
ls -lh "${DIST_DIR}/" | tail -n +2
echo ""
echo "Checksums:"
cat "${DIST_DIR}/sha256sums.txt"
