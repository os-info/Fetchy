#!/usr/bin/env bash
# build-iso.sh — Build a Fetchy portable Linux ISO based on antiX
#
# Usage:
#   ./scripts/build-iso.sh [options]
#
# Options:
#   --base-iso <path>     Path to antiX base ISO (downloaded if missing)
#   --binary <path>       Path to Fetchy Linux binary (default: dist/fetchy-linux-amd64)
#   --boot-mode <mode>    Boot mode: kiosk, desktop (default: desktop)
#   --agent-config <file> Reserved for a future auto mode (currently refused)
#   --output <path>       Output ISO path (default: fetchy-live.iso)
#   --sha256 <hex>        SHA256 of the base ISO (required; or set ANTIX_SHA256)
#   --help                Show this help
#
# Requirements: squashfs-tools, xorriso, wget (for ISO download)

set -euo pipefail

# Defaults
BASE_ISO=""
BINARY="dist/fetchy-linux-amd64"
BOOT_MODE="desktop"
AGENT_CONFIG=""
OUTPUT="fetchy-live.iso"
ANTIX_URL="https://sourceforge.net/projects/antix-linux/files/Final/antiX-23/antiX-23-net_x64-net.iso/download"
# Pinned SHA256 of the base ISO (M-11). Empty is fatal — never wget/unsquash unverified.
ANTIX_SHA256="${ANTIX_SHA256:-}"

# SECURITY: Ensure WORK_DIR is created safely (M15 — MEDIUM).
WORK_DIR="$(mktemp -d)" || { echo "FATAL: mktemp failed"; exit 1; }
[[ -d "$WORK_DIR" ]] || { echo "FATAL: WORK_DIR not created"; exit 1; }

usage() {
    head -n 16 "$0" | tail -n 14 | sed 's/^# //' | sed 's/^#//'
    exit 0
}

cleanup() {
    echo "Cleaning up ${WORK_DIR}..."
    sudo rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --base-iso)   BASE_ISO="$2"; shift 2;;
        --binary)     BINARY="$2"; shift 2;;
        --boot-mode)  BOOT_MODE="$2"; shift 2;;
        --agent-config) AGENT_CONFIG="$2"; shift 2;;
        --output)     OUTPUT="$2"; shift 2;;
        --sha256)     ANTIX_SHA256="$2"; shift 2;;
        --help)       usage;;
        *)            echo "Unknown option: $1"; usage;;
    esac
done

# SECURITY: Validate boot mode early to prevent unexpected behavior (M14 — MEDIUM).
case "$BOOT_MODE" in
    kiosk|desktop) ;;
    auto)
        # The old auto mode installed a systemd unit running
        # "fetchy acquire --headless". antiX boots sysvinit/runit (the unit
        # never ran) and acquire has no --headless flag. Refuse instead of
        # shipping an ISO that silently does nothing.
        echo "ERROR: --boot-mode auto is not supported yet (use desktop or kiosk; run fetchy from the console)"
        exit 1;;
    *) echo "ERROR: Invalid boot mode: $BOOT_MODE (valid: kiosk, desktop)"; exit 1;;
esac

if [[ -z "$ANTIX_SHA256" ]]; then
    echo "FATAL: ANTIX_SHA256 is empty"
    exit 1
fi
[[ "$ANTIX_SHA256" =~ ^[a-fA-F0-9]{64}$ ]] || {
    echo "FATAL: ANTIX_SHA256 is not a 64-char hex digest"
    exit 1
}

# Check dependencies
for cmd in unsquashfs mksquashfs xorriso md5sum sha256sum; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "ERROR: $cmd not found. Install squashfs-tools and xorriso."
        exit 1
    fi
done

# Check binary exists
if [[ ! -f "$BINARY" ]]; then
    echo "ERROR: Fetchy binary not found: $BINARY"
    echo "Build it first: make iso (or make build-for OS=linux ARCH=amd64)"
    exit 1
fi

# Download base ISO if needed
if [[ -z "$BASE_ISO" ]]; then
    BASE_ISO="${WORK_DIR}/antix-base.iso"
    echo "Downloading antiX base ISO..."
    wget -q --show-progress -O "$BASE_ISO" "$ANTIX_URL"
fi

if [[ ! -f "$BASE_ISO" ]]; then
    echo "ERROR: Base ISO not found: $BASE_ISO"
    exit 1
fi

echo "Verifying ISO checksum..."
echo "$ANTIX_SHA256  $BASE_ISO" | sha256sum -c || {
    echo "FATAL: ISO checksum mismatch — possible tampered download"
    exit 1
}

echo "=== Fetchy ISO Builder ==="
echo "Base ISO:    $BASE_ISO"
echo "Binary:      $BINARY"
echo "Boot mode:   $BOOT_MODE"
echo "Output:      $OUTPUT"
echo ""

# Step 1: Extract ISO contents
echo "[1/6] Extracting ISO..."
ISO_DIR="${WORK_DIR}/iso"
mkdir -p "$ISO_DIR"
xorriso -osirrox on -indev "$BASE_ISO" -extract / "$ISO_DIR" 2>/dev/null

# Step 2: Find and extract squashfs
echo "[2/6] Extracting squashfs filesystem..."
SQUASHFS=$(find "$ISO_DIR" -name "*.squashfs" -o -name "linuxfs" | head -1)
if [[ -z "$SQUASHFS" ]]; then
    echo "ERROR: No squashfs found in ISO"
    exit 1
fi

ROOT_DIR="${WORK_DIR}/root"
sudo unsquashfs -d "$ROOT_DIR" "$SQUASHFS"

# Step 3: Install Fetchy and dependencies
echo "[3/6] Installing Fetchy into filesystem..."
sudo cp "$BINARY" "${ROOT_DIR}/usr/local/bin/fetchy"
sudo chmod 700 "${ROOT_DIR}/usr/local/bin/fetchy"

# Install forensic tool dependencies if available in repos. The chroot needs
# a resolver; the base image's own resolv.conf is put back afterwards.
RESOLV_BAK=""
if [[ -e "${ROOT_DIR}/etc/resolv.conf" || -L "${ROOT_DIR}/etc/resolv.conf" ]]; then
    RESOLV_BAK="${WORK_DIR}/resolv.conf.base"
    sudo cp -a "${ROOT_DIR}/etc/resolv.conf" "$RESOLV_BAK"
fi
sudo rm -f "${ROOT_DIR}/etc/resolv.conf"
sudo cp /etc/resolv.conf "${ROOT_DIR}/etc/resolv.conf"
sudo chroot "$ROOT_DIR" apt-get update -qq 2>/dev/null || true
for pkg in dc3dd smartmontools hdparm pv dialog; do
    sudo chroot "$ROOT_DIR" apt-get install -y -qq "$pkg" 2>/dev/null || \
        echo "  Warning: $pkg not available, skipping"
done
sudo chroot "$ROOT_DIR" apt-get clean 2>/dev/null || true
sudo rm -f "${ROOT_DIR}/etc/resolv.conf"
if [[ -n "$RESOLV_BAK" ]]; then
    sudo cp -a "$RESOLV_BAK" "${ROOT_DIR}/etc/resolv.conf"
fi

# Create desktop shortcut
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

# Step 4: Configure boot mode
echo "[4/6] Configuring boot mode: $BOOT_MODE"
case "$BOOT_MODE" in
    kiosk)
        # Auto-login and start Fetchy TUI
        sudo mkdir -p "${ROOT_DIR}/etc/xdg/autostart"
        sudo tee "${ROOT_DIR}/etc/xdg/autostart/fetchy-kiosk.desktop" > /dev/null <<KIOSK
[Desktop Entry]
Name=Fetchy Kiosk
Exec=x-terminal-emulator -e "sudo /usr/local/bin/fetchy acquire --list-disks"
Terminal=false
Type=Application
X-GNOME-Autostart-enabled=true
KIOSK
        ;;
    auto)
        # Headless auto-start via systemd service
        if [[ -n "$AGENT_CONFIG" ]]; then
            sudo cp "$AGENT_CONFIG" "${ROOT_DIR}/etc/fetchy-agent.conf"
        fi
        sudo tee "${ROOT_DIR}/etc/systemd/system/fetchy-auto.service" > /dev/null <<SERVICE
[Unit]
Description=Fetchy Automatic Acquisition
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/fetchy acquire --headless
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SERVICE
        sudo chroot "$ROOT_DIR" systemctl enable fetchy-auto.service 2>/dev/null || true
        ;;
    desktop)
        # Just the desktop shortcut (already created above)
        echo "  Desktop mode: Fetchy available from applications menu"
        ;;
    *)
        echo "ERROR: Unknown boot mode: $BOOT_MODE"
        exit 1
        ;;
esac

# Step 5: Rebuild squashfs
echo "[5/6] Rebuilding squashfs..."
sudo rm -f "$SQUASHFS"
sudo mksquashfs "$ROOT_DIR" "$SQUASHFS" -comp xz -b 256K

# Step 6: Build ISO
echo "[6/6] Building ISO..."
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
echo "=== ISO built successfully ==="
echo "Output: $OUTPUT"
echo "Size:   $(du -h "$OUTPUT" | cut -f1)"
echo "SHA256: $OUT_SHA256 (also in ${OUTPUT}.sha256)"
echo ""
echo "Write to USB: sudo dd if=$OUTPUT of=/dev/sdX bs=4M status=progress"
