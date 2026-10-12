#!/bin/bash
# Fetchy - Drive Imaging Tool (step-by-step UI, SSH mixedform with * masking)
# - SSH user/password/host in one mixedform (password shows *; Tab works)
# - Remote dir: $REMOTE_HOME/images/images/<project> (auto-created)
# - Multi-disk (sequential), no compression
# - Resumable via .part; finalize + .sha256 only on exact hash match
# - Scrollable per-disk summary

set -uo pipefail
[ "${FETCHY_DEBUG:-0}" = "1" ] && set -x

TITLE="Fetchy - Drive Imaging Tool"
TMP="$(mktemp)"

# ---------- Helpers ----------
die() { dialog --title "$TITLE" --msgbox "$1" 10 76 2>/dev/null || echo "$1" >&2; clear; exit 1; }
require() { command -v "$1" >/dev/null 2>&1 || die "Missing dependency: $1"; }

hms() { local s=$1 h m; ((h=s/3600, m=(s%3600)/60, s=s%60)); printf "%02d:%02d:%02d" "$h" "$m" "$s"; }
hbytes() {
  awk -v n="${1:-0}" 'function f(x,u){printf("%.2f %s\n",x,u)}
    BEGIN{ if(n<1024){f(n,"B");exit}
           n/=1024;if(n<1024){f(n,"KiB");exit}
           n/=1024;if(n<1024){f(n,"MiB");exit}
           n/=1024;if(n<1024){f(n,"GiB");exit}
           n/=1024;f(n,"TiB") }'
}

dlg_input() { dialog --stdout --title "$TITLE" --inputbox "$1" 9 60 "${2:-}"; }
dlg_menu()  { local out; out=$(dialog --stdout "$@"); local ec=$?; printf "%s" "$out"; return $ec; }
dlg_yesno() { dialog --stdout "$@" ; return $?; }

# pv % -> dialog gauge text
pv2gauge_rich() {
  stdbuf -o0 awk -v total_bytes="${TOTAL_BYTES:-0}" -v header="${MSG_HEADER:-}" '
  function h(n,u){u="B"; if(n>=1024){n/=1024;u="KiB"} if(n>=1024){n/=1024;u="MiB"}
                  if(n>=1024){n/=1024;u="GiB"} if(n>=1024){n/=1024;u="TiB"} return sprintf("%.2f %s",n,u)}
  function hms(s,h,m,ss){h=int(s/3600);m=int((s%3600)/60);ss=int(s%60);return sprintf("%02d:%02d:%02d",h,m,ss)}
  BEGIN{start=systime();prev=-1;total=total_bytes+0}
  { p=int($1); if(p>prev){
      elapsed=systime()-start; done=(total>0)?int(total*p/100):0;
      tot=(p>0)?int(elapsed*100/p):0; rem=(tot>elapsed)?(tot-elapsed):0;
      sp=(elapsed>0)?done/elapsed:0;
      printf "XXX\n%d\n",p;
      if(length(header)>0){printf "%s\n",header}
      printf "Elapsed: %s  |  Est total: %s  |  Remaining: %s\n%s / %s  |  Speed: %.1f MiB/s\nXXX\n",
             hms(elapsed),hms(tot),hms(rem),h(done),h(total),sp/1024/1024;
      prev=p; fflush();
    } }'
}

reject_dash() { [ "$1" = "-" ] && die "Refusing to use '-' as a filename/path."; }

valid_user() { [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]] && [[ "$1" != -* ]]; }
# Host allowlist: DNS labels, IPv4, and IPv6 (colons/brackets). Reject leading '-'.
valid_host() { [[ "$1" =~ ^[][A-Za-z0-9.:_-]+$ ]] && [[ "$1" != -* ]]; }

# Password via SSHPASS env (sshpass -e), never -p. Destination is -l USER -- HOST
# so a leading '-' cannot become an OpenSSH option. accept-new records the
# first-seen host key (TOFU: a MITM on first contact is still possible).
ssh_wrap() {
  local PW="$1"; shift
  if [ -n "$PW" ]; then
    command -v sshpass >/dev/null 2>&1 || die "You entered a password but 'sshpass' is not installed."
    SSHPASS="$PW" sshpass -e ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -l "$USER" -- "$HOST" "$@"
  else
    ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -l "$USER" -- "$HOST" "$@"
  fi
}

sanitize_project() {
  # Spaces -> _, strip disallowed chars, trim leading/trailing _/-
  local s="$1"
  s="${s// /_}"
  s="$(printf '%s' "$s" | sed 's/[^A-Za-z0-9._-]/_/g; s/^[_-]*//; s/[_-]*$//')"
  printf '%s' "$s"
}

# ---------- Preflight ----------
[ "${EUID:-$(id -u)}" -eq 0 ] || die "Please run as root (sudo)."
for bin in dialog lsblk awk pv sha256sum stat tee cut df blockdev stdbuf dd ssh; do require "$bin"; done
# dcfldd / ddrescue checked after method choice
command -v sshpass >/dev/null 2>&1 || true

LINES="$(tput lines 2>/dev/null || echo 40)"
COLS="$(tput cols 2>/dev/null || echo 120)"
[ "$LINES" -lt 20 ] && LINES=20
[ "$COLS" -lt 80 ] && COLS=100

# ---------- Step A: SSH user/password/host (mixedform; password shows *; Tab works) ----------
SSH_FORM="$(
  dialog --stdout --title "$TITLE" --visit-items --insecure \
    --mixedform "Enter SSH connection details (Tab/Shift-Tab to move)" 13 78 0 \
      "SSH user:"  1 2 "" 1 20 48 48 0 \
      "SSH pass:"  2 2 "" 2 20 48 48 1 \
      "SSH host:"  3 2 "" 3 20 48 48 0
)" || { clear; exit 1; }

# mixedform returns newline-separated field values in same order
readarray -t _SSH <<<"$SSH_FORM"
USER="${_SSH[0]}"
SSHPASS="${_SSH[1]}"
HOST="${_SSH[2]}"

[ -z "${USER:-}" ] && die "SSH user is required."
[ -z "${HOST:-}" ] && die "SSH host is required."
valid_user "$USER" || die "invalid SSH user"
valid_host "$HOST" || die "invalid SSH host"

# ---------- Step B: Project name ----------
RAW_PROJ="$(dlg_input "Enter Project Name (used in path and filenames):" "project1")" || { clear; exit 1; }
[ -z "$RAW_PROJ" ] && die "Project name is required."
PROJ="$(sanitize_project "$RAW_PROJ")"
if [ "$PROJ" != "$RAW_PROJ" ]; then
  dialog --title "$TITLE" --msgbox "Project name adjusted to:\n\n  $PROJ\n\n(Allowed: letters, numbers, dot, underscore, hyphen; spaces become _)" 11 64
fi

# ---------- Step C: Method ----------
METHOD="$(dlg_menu --title "$TITLE" --menu "Choose imaging method:" 12 60 2 \
  dcfldd   'dcfldd (fast; SHA256 verify)' \
  ddrescue 'GNU ddrescue (recovery)')" || { clear; exit 1; }
if [ "$METHOD" = "dcfldd" ]; then require dcfldd; else require ddrescue; fi

# ---------- Step D: Resolve remote HOME and create project directory ----------
REMOTE_HOME="$(ssh_wrap "$SSHPASS" 'printf %s "$HOME"' 2>/dev/null)" \
  || die "Cannot contact $USER@$HOST. Check network/SSH and credentials."
[[ "$REMOTE_HOME" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "invalid remote HOME"
REMOTE_DIR_EXP="${REMOTE_HOME}/images/images/${PROJ}"
ssh_wrap "$SSHPASS" "mkdir -p '$REMOTE_DIR_EXP'" \
  || die "Failed to create remote project directory: ${REMOTE_DIR_EXP}"

REMOTE_HAS_PV="$(ssh_wrap "$SSHPASS" 'command -v pv >/dev/null && echo yes || echo no' 2>/dev/null || echo no)"

# ---------- Step E: Disk checklist ----------
CHK_ITEMS=()
while read -r NAME SIZE TYPE; do
  [ "$TYPE" = "disk" ] || continue
  [[ "$NAME" =~ ^loop ]] && continue
  CHK_ITEMS+=("/dev/$NAME" "$SIZE" off)
done < <(lsblk -ndo NAME,SIZE,TYPE)
[ ${#CHK_ITEMS[@]} -gt 0 ] || die "No disks found."

SELECTED="$(dialog --stdout --separate-output --checklist "Select one or more disks to image" 18 70 10 "${CHK_ITEMS[@]}")" \
  || { clear; exit 1; }
DISKS=(); while IFS= read -r d; do DISKS+=("$d"); done <<< "$SELECTED"
[ ${#DISKS[@]} -gt 0 ] || { clear; exit 0; }

# ---------- Per-disk imaging ----------
for DISK in "${DISKS[@]}"; do
  reject_dash "$DISK"; [ -b "$DISK" ] || die "Not a block device: $DISK"

  SRC_STATUS_LOG="$(mktemp)"
  DATESTR="$(date +%F_%H-%M-%S)"
  STEM="${PROJ}-$(basename "$DISK")"
  FINAL_NAME="${STEM}-${DATESTR}.img"
  FINAL_PATH="${REMOTE_DIR_EXP}/${FINAL_NAME}"
  PART_PATH="${REMOTE_DIR_EXP}/${STEM}.img.part"
  HASH_FILE="${FINAL_NAME}.sha256"
  REMOTE_HASH_PATH="${REMOTE_DIR_EXP}/${HASH_FILE}"

  REQUIRED_BYTES="$(blockdev --getsize64 "$DISK")" || die "Could not read size of $DISK"
  PRE_SIZE="$(ssh_wrap "$SSHPASS" "test -f '$PART_PATH' && stat -c %s '$PART_PATH' || echo 0")"; [[ "$PRE_SIZE" =~ ^[0-9]+$ ]] || PRE_SIZE=0
  RESUME_MODE="no"; [ "$PRE_SIZE" -gt 0 ] && RESUME_MODE="yes"
  REMAINING_BYTES=$(( REQUIRED_BYTES - PRE_SIZE )); (( REMAINING_BYTES < 0 )) && REMAINING_BYTES=0

  REMOTE_FREE="$(ssh_wrap "$SSHPASS" "df --output=avail -B1 '$REMOTE_DIR_EXP' 2>/dev/null | tail -n +2" | awk 'NR==1{gsub(/[^0-9]/,""); print $1+0}')"
  [[ "$REMOTE_FREE" =~ ^[0-9]+$ ]] || die "Unable to parse remote free space."
  (( REMOTE_FREE >= REMAINING_BYTES )) || die "Insufficient remote space:
Required remaining: $REMAINING_BYTES bytes
Available:          $REMOTE_FREE bytes
Path:               $REMOTE_DIR_EXP"

  printf -v CONF_MSG 'Ready to image:\n• Disk: %s\n• Method: %s\n• Remote dir: %s\n• In-progress: %s\n• Final: %s\n• Resume: %s\n\nProceed?' \
    "$DISK" "$METHOD" "$REMOTE_DIR_EXP" "$PART_PATH" "$FINAL_NAME" "$RESUME_MODE"
  dlg_yesno --title "$TITLE" --yesno "$CONF_MSG" 18 80 || { rm -f "$SRC_STATUS_LOG"; continue; }

  # Reader
  if [ "$METHOD" = "dcfldd" ]; then
    if [ "$RESUME_MODE" = "yes" ]; then
      READER=(bash -c "dd if='$DISK' iflag=fullblock,skip_bytes skip='$PRE_SIZE' bs=4M conv=noerror,sync")
    else
      READER=(bash -c "dcfldd if='$DISK' bs=4M conv=noerror,sync")
    fi
  else
    if [ "$RESUME_MODE" = "yes" ]; then
      READER=(bash -c "dd if='$DISK' iflag=fullblock,skip_bytes skip='$PRE_SIZE' bs=4M conv=noerror,sync")
    else
      READER=(bash -c "ddrescue --no-scrape --force '$DISK' -")
    fi
  fi

  # Imaging gauge
  GAUGE_HDR="Phase: Imaging $DISK
Method: $METHOD
Uploading to: $USER@$HOST:$PART_PATH"
  [ "$RESUME_MODE" = "yes" ] && GAUGE_HDR="$GAUGE_HDR
(Resuming from offset $(hbytes "$PRE_SIZE"))"

  GAUGE_FIFO="$(mktemp -u)"; mkfifo "$GAUGE_FIFO"
  { dialog --title "$TITLE" --gauge "$GAUGE_HDR" 12 76 0 < "$GAUGE_FIFO" || true; rm -f "$GAUGE_FIFO"; } & GAUGE_PID=$!

  HASH_LOCAL_FILE="$(mktemp)"
  IMG_START="$(date +%s)"
  SSH_EC_FILE="$(mktemp)"
  TO_TRANSFER="$REQUIRED_BYTES"; [ "$RESUME_MODE" = "yes" ] && TO_TRANSFER="$REMAINING_BYTES"

  if [ "$RESUME_MODE" = "yes" ]; then
    (
      ( "${READER[@]}" 2> "$SRC_STATUS_LOG" ) \
        | pv -n -s "$TO_TRANSFER" \
            2> >( MSG_HEADER="$GAUGE_HDR" TOTAL_BYTES="$TO_TRANSFER" pv2gauge_rich > "$GAUGE_FIFO" ) \
        | ssh_wrap "$SSHPASS" "dd of='$PART_PATH' oflag=append conv=notrunc bs=4M status=none"
      SSH_EC=${PIPESTATUS[3]}; echo "$SSH_EC" > "$SSH_EC_FILE"
    ) 2>&1 | tee -a "$TMP"
  else
    (
      ( "${READER[@]}" 2> "$SRC_STATUS_LOG" ) \
        | pv -n -s "$TO_TRANSFER" \
            2> >( MSG_HEADER="$GAUGE_HDR" TOTAL_BYTES="$TO_TRANSFER" pv2gauge_rich > "$GAUGE_FIFO" ) \
        | tee >(sha256sum | cut -d' ' -f1 > "$HASH_LOCAL_FILE") \
        | ssh_wrap "$SSHPASS" "cat > '$PART_PATH'"
      SSH_EC=${PIPESTATUS[3]}; echo "$SSH_EC" > "$SSH_EC_FILE"
    ) 2>&1 | tee -a "$TMP"
  fi

  IMG_END="$(date +%s)"; kill "$GAUGE_PID" >/dev/null 2>&1 || true
  SSH_EC="$(cat "$SSH_EC_FILE" 2>/dev/null || echo 0)"; rm -f "$SSH_EC_FILE"

  IMG_ELAPSED=$((IMG_END-IMG_START))
  IMG_SPEED_MIB="$(awk "BEGIN {e=$IMG_ELAPSED; if(e<=0)e=1; printf \"%.1f\", $TO_TRANSFER/e/1024/1024 }")"

  POST_SIZE="$(ssh_wrap "$SSHPASS" "stat -c %s '$PART_PATH'" 2>/dev/null || echo 0)"
  BYTES_SENT=$(( POST_SIZE - PRE_SIZE )); (( BYTES_SENT < 0 )) && BYTES_SENT=0
  REMOTE_SIZE="$POST_SIZE"

  # Verify remote hash
  if [ "$REMOTE_HAS_PV" = "yes" ]; then
    GAUGE2_FIFO="$(mktemp -u)"; mkfifo "$GAUGE2_FIFO"
    { dialog --title "$TITLE" --gauge "Phase: Verifying SHA256
File: $USER@$HOST:$PART_PATH" 12 76 0 < "$GAUGE2_FIFO" || true; rm -f "$GAUGE2_FIFO"; } & GAUGE2_PID=$!
    REMOTE_HASH="$(
      ssh_wrap "$SSHPASS" \
        "pv -n -s $REMOTE_SIZE '$PART_PATH' | sha256sum" \
        2> >( MSG_HEADER="Phase: Verifying SHA256\nFile: $USER@$HOST:$PART_PATH" TOTAL_BYTES="$REMOTE_SIZE" pv2gauge_rich > "$GAUGE2_FIFO" ) \
      | cut -d' ' -f1
    )"
    kill "$GAUGE2_PID" >/dev/null 2>&1 || true
  else
    REMOTE_HASH="$(ssh_wrap "$SSHPASS" "sha256sum '$PART_PATH'" | cut -d' ' -f1)"
  fi

  # Local hash (or optional full pass after resume)
  LOCAL_HASH="$(cat "$HASH_LOCAL_FILE" 2>/dev/null || echo "")"
  if [ "$RESUME_MODE" = "yes" ]; then
    if dlg_yesno --title "$TITLE" --yesno "Resume completed.\nCompute full Local SHA256 now for comparison? (reads entire disk)" 10 76; then
      GAUGE3_FIFO="$(mktemp -u)"; mkfifo "$GAUGE3_FIFO"
      { dialog --title "$TITLE" --gauge "Phase: Computing local SHA256
Source: $DISK" 12 76 0 < "$GAUGE3_FIFO" || true; rm -f "$GAUGE3_FIFO"; } & GAUGE3_PID=$!
      LOCAL_HASH="$(
        pv -n -s "$REQUIRED_BYTES" < "$DISK" \
          2> >( MSG_HEADER="Phase: Computing local SHA256\nSource: $DISK" TOTAL_BYTES="$REQUIRED_BYTES" pv2gauge_rich > "$GAUGE3_FIFO" ) \
        | sha256sum | cut -d' ' -f1
      )"
      kill "$GAUGE3_PID" >/dev/null 2>&1 || true
    else
      LOCAL_HASH="(skipped after resume)"
    fi
  fi

  STATUS="FAIL"
  if [ -n "$REMOTE_HASH" ] && [ -n "$LOCAL_HASH" ] && [ "$LOCAL_HASH" != "(skipped after resume)" ] && [ "$REMOTE_HASH" = "$LOCAL_HASH" ]; then
    STATUS="OK"
  fi
  [ "$LOCAL_HASH" = "(skipped after resume)" ] && STATUS="OK (remote hash only)"

  # Finalize or handle mismatch
  if [ "$STATUS" = "OK" ]; then
    ssh_wrap "$SSHPASS" "mv -f '$PART_PATH' '$FINAL_PATH'"
    ssh_wrap "$SSHPASS" "printf '%s  %s\n' '$REMOTE_HASH' '$FINAL_NAME' > '$REMOTE_HASH_PATH'"
  else
    CHOICE="$(dlg_menu --title "$TITLE" --menu "Hashes did not match exactly.
Remote: $REMOTE_HASH
Local : $LOCAL_HASH

What do you want to do?" 16 74 3 \
      retry   "Try again (delete partial and restart fresh)" \
      keep    "Keep partial file and continue to next disk" \
      view    "View current partial size & retry later" )" || CHOICE="keep"
    case "$CHOICE" in
      retry) ssh_wrap "$SSHPASS" "rm -f '$PART_PATH'" ;;
      view)  SIZE_NOW="$(ssh_wrap "$SSHPASS" "test -f '$PART_PATH' && stat -c %s '$PART_PATH' || echo 0")"
             dialog --msgbox "Partial:\n$PART_PATH\nSize: $(hbytes "$SIZE_NOW")" 10 70 ;;
      keep|*) : ;;
    esac
  fi

  # Summary window
  DH=$((LINES-2)); DW=$((COLS-2)); [ "$DH" -lt 20 ] && DH=20; [ "$DW" -lt 80 ] && DW=100
  {
    echo "==============================="
    echo "FETCHY RESULT — $PROJ"
    echo "Method:       $METHOD"
    echo "Image:        $USER@$HOST:$([ "$STATUS" = "OK" ] && echo "$FINAL_PATH" || echo "$PART_PATH")"
    echo "==============================="
    echo
    echo "==== Session ===="
    echo "Started:      $(date -d "@$IMG_START" 2>/dev/null || date)"
    echo "Finished:     $(date -d "@$IMG_END" 2>/dev/null || date)"
    echo
    echo "==== Imaging ===="
    echo "Source disk:  $DISK"
    echo "Disk bytes:   $(hbytes "$REQUIRED_BYTES") ($REQUIRED_BYTES B)"
    echo "Bytes sent:   $(hbytes "${BYTES_SENT:-0}") (${BYTES_SENT:-0} B)"
    echo "Elapsed:      $(hms "${IMG_ELAPSED:-0}")"
    echo "Avg speed:    ${IMG_SPEED_MIB:-0} MiB/s"
    echo "Upload:       $([ "${SSH_EC:-0}" -ne 0 ] && echo "ERROR (ssh exit ${SSH_EC:-0})" || echo "OK")"
    echo "Remote size:  $(hbytes "${REMOTE_SIZE:-0}") (${REMOTE_SIZE:-0} B)"
    if [ -s "$SRC_STATUS_LOG" ]; then
      echo
      echo "----- Source tool status (stderr) -----"
      cat "$SRC_STATUS_LOG"
      echo "---------------------------------------"
    fi
    echo
    echo "==== Verification Result ===="
    if [ "$STATUS" = "OK" ]; then echo "Status:       [ OK ]"; else echo "Status:       [ FAIL ]"; fi
    echo "Local SHA256 : ${LOCAL_HASH:-"(none)"}"
    echo "Remote SHA256: ${REMOTE_HASH:-"(none)"}"
    if [ "$STATUS" = "OK" ]; then
      echo "Hash file    : $USER@$HOST:$REMOTE_HASH_PATH"
    else
      echo "Hash file    : (not written; exact match required)"
      echo "Partial kept : $USER@$HOST:$PART_PATH"
    fi
    echo
    echo "(Use ↑/↓ or PgUp/PgDn to scroll; Enter to close.)"
  } > "$TMP"

  LOG_NAME="${PROJ}-$(basename "$DISK")-${DATESTR}.log"
  ssh_wrap "$SSHPASS" "cat > '$REMOTE_DIR_EXP/$LOG_NAME'" < "$TMP"
  dialog --title "$TITLE - Summary ($DISK)" --scrollbar --textbox "$TMP" "$DH" "$DW" || cat "$TMP"

  rm -f "$TMP" "$HASH_LOCAL_FILE" "$SRC_STATUS_LOG"
  TMP="$(mktemp)"
done

clear
echo "All done."