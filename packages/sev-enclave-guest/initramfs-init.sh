#!/bin/busybox sh
set -eu
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# 1. Mount strictly virtual & in-RAM filesystems (NEVER mount any block disk).
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
if [ -c /dev/console ]; then
  exec >/dev/console 2>&1 </dev/console
fi
/bin/busybox mkdir -p /dev/pts /dev/shm /tmp /run /etc
/bin/busybox mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /tmp
/bin/busybox mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm
/bin/busybox mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run

# 2. Load ENA NIC, AMD SEV-SNP guest, and TPM 2.0 kernel modules.
for mod in af_packet ena ccp sev-guest tpm_tis tpm_crb; do
  /sbin/modprobe "$mod" 2>/dev/null || true
done

for _ in 1 2 3 4 5 6; do
  [ -e /dev/sev-guest ] && [ -e /dev/tpmrm0 ] && break
  /bin/busybox sleep 0.5
done
/bin/busybox ls -l /dev/sev* /dev/tpm* 2>/dev/null || true

# 3. Configure loopback and primary ENA network interface via DHCP.
/bin/busybox ip link set lo up
IFACE=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
  for cand in /sys/class/net/*; do
    n=$(/bin/busybox basename "$cand")
    if [ "$n" != "lo" ]; then
      IFACE="$n"
      break
    fi
  done
  [ -n "$IFACE" ] && break
  /bin/busybox sleep 0.5
done

if [ -z "$IFACE" ]; then
  echo "paxiom-uki-init: FATAL no network interface detected"
  /bin/busybox sleep 10
  exit 1
fi

/bin/busybox ip link set "$IFACE" up
/bin/busybox udhcpc -i "$IFACE" -q -n -t 12 -T 2 -s /etc/udhcpc.script

echo "paxiom-uki-init: network online ($IFACE); running JSON-only IMDSv2 + SEV-SNP VLEK bootstrap"
/usr/bin/node /opt/paxiom/bootstrap-imds-certs.mjs

echo "paxiom-uki-init: launching measured paxiom-sev-enclave v3 daemon (zero-ssh, zero-ssm, zero-disk)"
export ENCLAVE_PORT=8791
while true; do
  /usr/bin/node /opt/paxiom/enclave-daemon.mjs || true
  /bin/busybox sleep 2
done
