#!/usr/bin/env bash
# Reproducible Unified Kernel Image (BOOTX64.EFI) & NitroTPM PCR4/PCR7/PCR12 Builder.
# Produces a single UEFI PE/COFF binary bundling the AWS Linux 6.8+ kernel, locked cmdline,
# and immutable in-RAM initramfs (Node 20, VirTEE/snpguest v0.11.0, aws/NitroTPM-Tools v2.0.0
# static nitro-tpm-attest, and enclave-daemon.mjs) with ZERO sshd, ZERO ssm-agent, and ZERO cloud-init.

set -euo pipefail

OUT_DIR="${1:-/tmp/paxiom-uki-out}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export SOURCE_DATE_EPOCH=0
export TZ=UTC

SNPGUEST_URL="https://github.com/virtee/snpguest/releases/download/v0.11.0/snpguest"
SNPGUEST_SHA256="51b4d3eafd4f5a68bc3b2dc2fb858253b37790ea691b927266bde5ebfdc2a9a8"
NITRO_TPM_TOOLS_COMMIT="7ef1facac1fed0c989b49f5086f297b678653f77"
KERNEL_CMDLINE="console=ttyS0,115200n8 rdinit=/init panic=10 efi=noruntime"

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"
trap 'sudo rm -rf "$WORK"' EXIT

echo "=== 1. Installing Ubuntu 24.04 AWS kernel & UEFI stub packages ==="
sudo DEBIAN_FRONTEND=noninteractive INITRD=No apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive INITRD=No apt-get install -y -qq --no-install-recommends \
  linux-image-aws \
  linux-modules-extra-aws \
  systemd-boot-efi \
  systemd-ukify \
  busybox-static \
  kmod \
  ca-certificates \
  binutils \
  cpio \
  zstd \
  jq \
  curl

KVER="$(ls /lib/modules | grep -- '-aws$' | sort -V | tail -n1)"
if [ -z "$KVER" ] || [ ! -f "/boot/vmlinuz-${KVER}" ]; then
  echo "FATAL: linux-image-aws kernel not found in /boot" >&2
  exit 1
fi
sudo chmod 0644 "/boot/vmlinuz-${KVER}"
echo "Selected AWS kernel: ${KVER}"

echo "=== 2. Building static aws/NitroTPM-Tools (nitro-tpm-attest & nitro-tpm-pcr-compute) ==="
git clone --quiet https://github.com/aws/NitroTPM-Tools.git "$WORK/NitroTPM-Tools"
git -C "$WORK/NitroTPM-Tools" checkout --quiet "$NITRO_TPM_TOOLS_COMMIT"
docker build --quiet --file "$WORK/NitroTPM-Tools/docker/builder.Dockerfile" --tag nitro-tpm-tools-builder "$WORK/NitroTPM-Tools"
docker run --rm --volume "$WORK/NitroTPM-Tools:/mnt" nitro-tpm-tools-builder \
  cargo build --release --bins --locked
sudo chown -R "$(id -u):$(id -g)" "$WORK/NitroTPM-Tools/target"

NITRO_ATTEST_BIN="$WORK/NitroTPM-Tools/target/release/nitro-tpm-attest"
NITRO_PCR_BIN="$WORK/NitroTPM-Tools/target/release/nitro-tpm-pcr-compute"
if readelf --program-headers "$NITRO_ATTEST_BIN" | grep -q INTERP; then
  echo "FATAL: Expected static musl nitro-tpm-attest binary without PT_INTERP" >&2
  exit 1
fi
cp "$NITRO_PCR_BIN" "$OUT_DIR/nitro-tpm-pcr-compute"
chmod 0755 "$OUT_DIR/nitro-tpm-pcr-compute"

echo "=== 3. Downloading & verifying VirTEE/snpguest v0.11.0 and AMD Milan VLEK chain ==="
curl -fsSL "$SNPGUEST_URL" -o "$WORK/snpguest"
echo "${SNPGUEST_SHA256}  $WORK/snpguest" | sha256sum -c -
chmod 0755 "$WORK/snpguest"

curl -fsSL "https://kdsintf.amd.com/vlek/v1/Milan/cert_chain" -o "$WORK/cert_chain.pem"

echo "=== 4. Assembling minimal zero-SSH / zero-SSM initramfs ==="
INITRD="$WORK/initrd"
mkdir -p "$INITRD"/{bin,sbin,usr/bin,usr/local/bin,lib,lib64,etc/ssl/certs,etc/paxiom-snp-certs,opt/paxiom,proc,sys,dev,tmp,run}

BUSY_BIN="$(command -v busybox)"
cp -L "$BUSY_BIN" "$INITRD/bin/busybox"
chmod 0755 "$INITRD/bin/busybox"
ln -sf /bin/busybox "$INITRD/bin/sh"

copy_elf_with_libs() {
  local src="$1"
  local dst="$2"
  mkdir -p "$(dirname "$INITRD$dst")"
  cp -L "$src" "$INITRD$dst"
  chmod 0755 "$INITRD$dst"
  ldd "$src" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' | while read -r lib; do
    if [ -f "$lib" ]; then
      mkdir -p "$INITRD$(dirname "$lib")"
      cp -L "$lib" "$INITRD$lib"
    fi
  done
}

NODE_BIN="$(command -v node)"
KMOD_BIN="$(command -v kmod)"
copy_elf_with_libs "$NODE_BIN" "/usr/bin/node"
copy_elf_with_libs "$KMOD_BIN" "/bin/kmod"
ln -sf /bin/kmod "$INITRD/sbin/modprobe"
copy_elf_with_libs "$WORK/snpguest" "/usr/local/bin/snpguest"
cp "$NITRO_ATTEST_BIN" "$INITRD/usr/local/bin/nitro-tpm-attest"
chmod 0755 "$INITRD/usr/local/bin/nitro-tpm-attest"

# Copy glibc NSS DNS resolver shared objects dynamically loaded by Node getaddrinfo()
for nss in /lib/x86_64-linux-gnu/libnss_dns.so* /lib/x86_64-linux-gnu/libnss_files.so* /lib/x86_64-linux-gnu/libresolv.so*; do
  if [ -e "$nss" ]; then
    mkdir -p "$INITRD/lib/x86_64-linux-gnu"
    cp -L "$nss" "$INITRD/lib/x86_64-linux-gnu/"
  fi
done

cat > "$INITRD/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files dns
EOF
cat > "$INITRD/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
EOF
cp /etc/ssl/certs/ca-certificates.crt "$INITRD/etc/ssl/certs/ca-certificates.crt"
cp "$WORK/cert_chain.pem" "$INITRD/etc/paxiom-snp-certs/cert_chain.pem"

# Copy required kernel modules (ena, ccp, sev-guest, tpm_tis, tpm_crb, af_packet) + transitive deps
mkdir -p "$INITRD/lib/modules/${KVER}"
cp "/lib/modules/${KVER}/modules.order" "/lib/modules/${KVER}/modules.builtin" "/lib/modules/${KVER}/modules.builtin.modinfo" "$INITRD/lib/modules/${KVER}/" 2>/dev/null || true

for modname in af_packet ena ccp sev-guest tpm_tis tpm_crb; do
  modprobe -d / -S "${KVER}" --show-depends "$modname" 2>/dev/null | awk '/^insmod / {print $2}' | while read -r ko; do
    if [ -f "$ko" ]; then
      mkdir -p "$INITRD$(dirname "$ko")"
      cp "$ko" "$INITRD$ko"
    fi
  done || true
done
depmod -b "$INITRD" "${KVER}"

# Copy Paxiom enclave guest code & PID 1 init
cp "$SCRIPT_DIR/enclave-daemon.mjs" "$INITRD/opt/paxiom/enclave-daemon.mjs"
cp "$SCRIPT_DIR/bootstrap-imds-certs.mjs" "$INITRD/opt/paxiom/bootstrap-imds-certs.mjs"
cp "$SCRIPT_DIR/udhcpc.script" "$INITRD/etc/udhcpc.script"
cp "$SCRIPT_DIR/initramfs-init.sh" "$INITRD/init"
chmod 0755 "$INITRD/etc/udhcpc.script" "$INITRD/init"
chmod 0644 "$INITRD/opt/paxiom/enclave-daemon.mjs" "$INITRD/opt/paxiom/bootstrap-imds-certs.mjs"

# Audit invariant: forbid sshd, amazon-ssm-agent, or cloud-init inside initramfs
if find "$INITRD" -iname '*sshd*' -o -iname '*ssm-agent*' -o -iname '*cloud-init*' | grep -q .; then
  echo "FATAL: Remote access or cloud-init binary detected inside initramfs!" >&2
  exit 1
fi

echo "=== 5. Running build-time chroot verification on every ELF binary ==="
sudo chroot "$INITRD" /usr/bin/node --check /opt/paxiom/enclave-daemon.mjs
sudo chroot "$INITRD" /usr/bin/node --check /opt/paxiom/bootstrap-imds-certs.mjs
sudo chroot "$INITRD" /usr/local/bin/snpguest --version
sudo chroot "$INITRD" /usr/local/bin/nitro-tpm-attest --help >/dev/null
sudo chroot "$INITRD" /sbin/modprobe --version >/dev/null

echo "=== 6. Packing reproducible initramfs.cpio.gz and Unified Kernel Image (BOOTX64.EFI) ==="
find "$INITRD" -exec touch -h -d "@0" {} +
(
  cd "$INITRD"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --reproducible --quiet | gzip -n -9 > "$WORK/initramfs.cpio.gz"
)

STUB_EFI="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
UKIFY_BIN="$(command -v ukify || echo /usr/lib/systemd/ukify)"
"$UKIFY_BIN" build \
  --efi-arch=x64 \
  --stub="$STUB_EFI" \
  --linux="/boot/vmlinuz-${KVER}" \
  --initrd="$WORK/initramfs.cpio.gz" \
  --cmdline="$KERNEL_CMDLINE" \
  --output="$OUT_DIR/BOOTX64.EFI"

chmod 0644 "$OUT_DIR/BOOTX64.EFI"

echo "=== 7. Precomputing AWS NitroTPM PCR4, PCR7, and PCR12 measurements ==="
PCR_RAW="$("$OUT_DIR/nitro-tpm-pcr-compute" --image "$OUT_DIR/BOOTX64.EFI")"
BOOT_SHA="$(sha256sum "$OUT_DIR/BOOTX64.EFI" | awk '{print $1}')"
DAEMON_SHA="$(sha256sum "$SCRIPT_DIR/enclave-daemon.mjs" | awk '{print $1}')"

jq -n \
  --argjson pcrs "$PCR_RAW" \
  --arg ukiSha256 "$BOOT_SHA" \
  --arg guestCodeSha256 "$DAEMON_SHA" \
  --arg kernelRelease "$KVER" \
  --arg cmdline "$KERNEL_CMDLINE" \
  --arg nitroTpmToolsCommit "$NITRO_TPM_TOOLS_COMMIT" \
  --arg snpguestSha256 "$SNPGUEST_SHA256" \
  '{
    scheme: "paxiom.sev-snp.v3+aws-nitrotpm-v2",
    bootx64EfiSha256: $ukiSha256,
    guestCodeSha256: $guestCodeSha256,
    kernelRelease: $kernelRelease,
    kernelCmdline: $cmdline,
    nitroTpmToolsCommit: $nitroTpmToolsCommit,
    snpguestSha256: $snpguestSha256,
    measurements: $pcrs.Measurements
  }' > "$OUT_DIR/pcr-measurements.json"

cat "$OUT_DIR/pcr-measurements.json"
ls -lh "$OUT_DIR/BOOTX64.EFI"
