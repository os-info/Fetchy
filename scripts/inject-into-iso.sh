#!/usr/bin/env bash
# inject-into-iso.sh — Inject Fetchy into any squashfs-based live Linux ISO
#
# Usage:
#   ./scripts/inject-into-iso.sh --input <source.iso> --binary <fetchy> --output <output.iso> --sha256 <hex>
#
# Tested with: antiX, Kali, Ubuntu Live, Debian Live
#
# Requirements: squashfs-tools, xorriso

set -euo pipefail

INPUT=""
BINARY=""
OUTPUT=""
SHA256=""
# SECURITY: Ensure WORK_DIR is created safely (M15 — MEDIUM).
WORK_DIR="$(mktemp -d)" || { echo "FATAL: mktemp failed"; exit 1; }
[[ -d "$WORK_DIR" ]] || { echo "FATAL: WORK_DIR not created"; exit 1; }

usage() {
    echo "Usage: $0 --input <source.iso> --binary <fetchy-binary> --output <output.iso> --sha256 <hex>"
    echo ""
    echo "Inject Fetchy into any squashfs-based live Linux ISO."
    echo "The binary is placed at /usr/local/bin/fetchy with a desktop shortcut."
    echo "--sha256 is required; unverified ISOs are refused."
    exit 0
}

cleanup() {
    sudo rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
    case "$1" in
        --input)   INPUT="$2"; shift 2;;
        --binary)  BINARY="$2"; shift 2;;
        --output)  OUTPUT="$2"; shift 2;;
        --sha256)  SHA256="$2"; shift 2;;
        --help)    usage;;
        *)         echo "Unknown: $1"; usage;;
    esac
done

if [[ -z "$INPUT" || -z "$BINARY" || -z "$OUTPUT" ]]; then
    echo "ERROR: --input, --binary, and --output are required"
    usage
fi
if [[ -z "$SHA256" ]]; then
    echo "ERROR: --sha256 is required (refusing unverified ISO)"
    exit 1
fi
[[ "$SHA256" =~ ^[a-fA-F0-9]{64}$ ]] || {
    echo "FATAL: --sha256 is not a 64-char hex digest"
    exit 1
}
if [[ ! -f "$INPUT" ]]; then
    echo "ERROR: Input ISO not found: $INPUT"
    exit 1
fi

for cmd in unsquashfs mksquashfs xorriso md5sum sha256sum; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "ERROR: $cmd required. Install squashfs-tools and xorriso."
        exit 1
    fi
done

echo "=== Fetchy ISO Injector ==="
echo "Input:  $INPUT"
echo "Binary: $BINARY"
echo "Output: $OUTPUT"
echo ""

echo "Verifying ISO checksum..."
echo "$SHA256  $INPUT" | sha256sum -c || {
    echo "FATAL: ISO checksum mismatch — refusing to unsquash"
    exit 1
}

# Extract ISO
echo "[1/5] Extracting ISO..."
ISO_DIR="${WORK_DIR}/iso"
mkdir -p "$ISO_DIR"
xorriso -osirrox on -indev "$INPUT" -extract / "$ISO_DIR" 2>/dev/null

# Find squashfs (different distros use different paths/names)
echo "[2/5] Finding squashfs..."
SQUASHFS=$(find "$ISO_DIR" -name "*.squashfs" -o -name "filesystem.squashfs" -o -name "linuxfs" -o -name "01-filesystem.squashfs" 2>/dev/null | head -1)
if [[ -z "$SQUASHFS" ]]; then
    echo "ERROR: No squashfs filesystem found in ISO"
    echo "This ISO may not be squashfs-based."
    exit 1
fi
echo "  Found: $SQUASHFS"

# Extract and modify squashfs
echo "[3/5] Injecting Fetchy..."
ROOT_DIR="${WORK_DIR}/root"
sudo unsquashfs -d "$ROOT_DIR" "$SQUASHFS"

sudo cp "$BINARY" "${ROOT_DIR}/usr/local/bin/fetchy"
sudo chmod 700 "${ROOT_DIR}/usr/local/bin/fetchy"

# Add desktop entry
sudo mkdir -p "${ROOT_DIR}/usr/share/applications"
sudo tee "${ROOT_DIR}/usr/share/applications/fetchy.desktop" > /dev/null <<DESKTOP
[Desktop Entry]
Name=Fetchy Forensic Acquisition
Comment=Forensic disk imaging and secure transport
Exec=sudo /usr/local/bin/fetchy acquire --list-disks
Terminal=true
Type=Application
Icon=drive-harddisk
Categories=System;Utility;
DESKTOP

# Rebuild squashfs
echo "[4/5] Rebuilding squashfs..."
sudo rm -f "$SQUASHFS"
sudo mksquashfs "$ROOT_DIR" "$SQUASHFS" -comp xz -b 256K

# Rebuild ISO
echo "[5/5] Building output ISO..."
# Rebuild the ISO from the base image: same volume id, same El Torito BIOS
# and UEFI entries, same isohybrid MBR/GPT. Only the live root (and its
# checksum file, when the base ships one) is replaced.
SQUASH_REL="${SQUASHFS#"$ISO_DIR"}"
MAP_ARGS=(-map "$SQUASHFS" "$SQUASH_REL")
if [[ -f "${SQUASHFS}.md5" ]]; then
    SQUASH_NAME="$(basename "$SQUASHFS")"
    sudo rm -f "${SQUASHFS}.md5"
    (cd "$(dirname "$SQUASHFS")" && md5sum "$SQUASH_NAME") | sudo tee "${SQUASHFS}.md5" > /dev/null
    MAP_ARGS+=(-map "${SQUASHFS}.md5" "${SQUASH_REL}.md5")
fi
rm -f "$OUTPUT"
xorriso -indev "$BASE_ISO" -outdev "$OUTPUT" \
    "${MAP_ARGS[@]}" \
    -boot_image any replay
if [[ ! -s "$OUTPUT" ]]; then
    echo "ERROR: xorriso did not write $OUTPUT"
    exit 1
fi
OUT_SHA256="$(sha256sum "$OUTPUT" | cut -d' ' -f1)"
echo "$OUT_SHA256  $(basename "$OUTPUT")" > "${OUTPUT}.sha256"

echo ""
echo "=== Done ==="
echo "Output: $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
echo "SHA256: $OUT_SHA256 (also in ${OUTPUT}.sha256)"
