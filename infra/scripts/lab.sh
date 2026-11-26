#!/usr/bin/env bash
# Manage the SENTINEL-DNS lab on libvirt (qemu:///system).
#   lab.sh fetch [defense|attacker] download base images into the libvirt pool (no RAM needed)
#   lab.sh up [defense|attacker]   create network + VMs (idempotent)
#   lab.sh down [defense|attacker] destroy and undefine VMs (keeps base images)
#   lab.sh status
set -euo pipefail

export LIBVIRT_DEFAULT_URI=qemu:///system
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INFRA="$ROOT/infra"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/sentinel-dns"
POOL=default
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-$HOME/.ssh/id_ed25519.pub}"

UBUNTU_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
KALI_INDEX="https://kali.download/cloud-images/current/"

# Per-VM settings (disk overlay = max(20 GiB, base image size) on top of the shared base)
declare -A RAM=([defense]=2048 [attacker]=1536)
declare -A CPUS=([defense]=2 [attacker]=1)
declare -A BASE=([defense]=sentinel-base-ubuntu.qcow2 [attacker]=sentinel-base-kali.qcow2)
declare -A OSV=([defense]=ubuntu24.04 [attacker]=debiantesting)
# Kali's cloud kernel resets immediately under legacy BIOS boot; boot it with UEFI
# (secure boot off). Ubuntu boots fine either way.
declare -A BOOT=(
  [defense]=""
  [attacker]="--boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no"
)
declare -A NICS=(
  [defense]="--network network=default,mac=52:54:00:5e:00:0a,model=virtio --network network=sentinel-lab,mac=52:54:00:5e:10:0a,model=virtio"
  [attacker]="--network network=sentinel-lab,mac=52:54:00:5e:10:14,model=virtio"
)

log() { printf '\e[1;34m==>\e[0m %s\n' "$*"; }

ensure_network() {
  if ! virsh net-info sentinel-lab &>/dev/null; then
    log "Defining network sentinel-lab"
    virsh net-define "$INFRA/network/sentinel-lab.xml"
    virsh net-autostart sentinel-lab
  fi
  # no grep -q: with pipefail, an early grep exit can SIGPIPE virsh and fail the test
  virsh net-list --name | grep -x sentinel-lab >/dev/null || virsh net-start sentinel-lab
}

upload_volume() { # $1 local qcow2, $2 volume name
  local size; size=$(stat -c %s "$1")
  virsh vol-create-as "$POOL" "$2" "$size" --format qcow2
  virsh vol-upload --pool "$POOL" "$2" "$1"
}

ensure_base() { # $1 vm
  local vol=${BASE[$1]}
  virsh vol-info --pool "$POOL" "$vol" &>/dev/null && return
  mkdir -p "$CACHE"
  if [[ $1 == defense ]]; then
    log "Downloading Ubuntu 24.04 cloud image"
    curl -fL --progress-bar -o "$CACHE/ubuntu.img" "$UBUNTU_URL"
    qemu-img convert -O qcow2 "$CACHE/ubuntu.img" "$CACHE/$vol"
  else
    local name
    name=$(curl -fsL "$KALI_INDEX" | grep -oE 'kali-linux-[0-9.]+-cloud-genericcloud-amd64\.tar\.xz' | head -1)
    [[ -n $name ]] || { echo "Could not find a Kali cloud image at $KALI_INDEX" >&2; exit 1; }
    log "Downloading $name"
    curl -fL --progress-bar -o "$CACHE/$name" "$KALI_INDEX$name"
    tar -xJf "$CACHE/$name" -C "$CACHE" disk.raw
    qemu-img convert -O qcow2 "$CACHE/disk.raw" "$CACHE/$vol"
    rm -f "$CACHE/disk.raw"
  fi
  log "Uploading base volume $vol to pool $POOL"
  upload_volume "$CACHE/$vol" "$vol"
}

create_vm() { # $1 vm
  local vm=$1 name="sentinel-$1"
  if virsh dominfo "$name" &>/dev/null; then log "$name already exists"; return; fi
  ensure_base "$vm"
  [[ -f $SSH_PUBKEY_FILE ]] || { echo "Missing SSH public key $SSH_PUBKEY_FILE" >&2; exit 1; }

  local ud; ud=$(mktemp --suffix=.yaml)
  VM_NAME="$name" SSH_PUBKEY="$(cat "$SSH_PUBKEY_FILE")" \
    envsubst '${VM_NAME} ${SSH_PUBKEY}' < "$INFRA/cloud-init/user-data.tmpl" > "$ud"

  local base_path; base_path=$(virsh vol-path --pool "$POOL" "${BASE[$vm]}")
  # The overlay must be at least as large as the base image's virtual size, or the guest
  # sees a truncated disk (the Kali cloud image is ~25 GiB virtual) and fails to boot.
  local base_bytes size_gib
  base_bytes=$(virsh vol-info --pool "$POOL" "${BASE[$vm]}" --bytes | awk '/Capacity/ {print $2}')
  size_gib=$(( (base_bytes + 1073741823) / 1073741824 ))
  (( size_gib < 20 )) && size_gib=20
  log "Creating $name (${RAM[$vm]} MiB, ${CPUS[$vm]} vCPU)"
  # shellcheck disable=SC2086
  virt-install --name "$name" --memory "${RAM[$vm]}" --vcpus "${CPUS[$vm]}" \
    --os-variant "${OSV[$vm]}" --import \
    --disk "pool=$POOL,size=$size_gib,backing_store=$base_path,backing_format=qcow2,bus=virtio" \
    ${NICS[$vm]} ${BOOT[$vm]} \
    --cloud-init "user-data=$ud,network-config=$INFRA/cloud-init/$vm-network.yaml" \
    --graphics none --noautoconsole
  rm -f "$ud"
}

targets() { if [[ $# -gt 0 ]]; then echo "$@"; else echo defense attacker; fi; }

case "${1:-}" in
  fetch)
    shift
    for vm in $(targets "$@"); do ensure_base "$vm"; done ;;
  up)
    shift; ensure_network
    for vm in $(targets "$@"); do create_vm "$vm"; done
    log "Done. Wait ~1 min for cloud-init, then: make provision" ;;
  down)
    shift
    for vm in $(targets "$@"); do
      virsh destroy "sentinel-$vm" 2>/dev/null || true
      virsh undefine "sentinel-$vm" --remove-all-storage --nvram 2>/dev/null || true
    done ;;
  status)
    virsh net-list --all | grep -E 'Name|sentinel' || true
    virsh list --all | grep -E 'Name|sentinel' || true ;;
  *) echo "usage: $0 {fetch|up|down|status} [defense|attacker]" >&2; exit 2 ;;
esac
