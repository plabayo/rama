#!/usr/bin/env bash
# Run only on a disposable Google APIs emulator. Cronet requires a known
# system root for QUIC even when app-local trust already validates the chain.
set -euo pipefail

package=$1
ca=$2
[[ $(adb shell getprop ro.kernel.qemu) == 1 ]] || {
    echo "Cronet fixture requires an Android emulator" >&2
    exit 1
}

# Start the app without a target so its private mount namespace exists
# before Cronet initializes. Force-stopping it drops both mounts.
adb shell am start -W -n "$package/org.ramaproxy.fp.MainActivity"
pid=$(adb shell pidof "$package")
[[ $pid =~ ^[0-9]+$ ]]
digest=$(openssl x509 -in "$ca" -subject_hash_old -noout)

# Chromium checks the legacy directory and Android 14+ reads Conscrypt.
# Expose the same temporary store to both, only inside this process.
adb shell su 0 nsenter --mount="/proc/$pid/ns/mnt" sh <<EOF
set -eu
system=/system/etc/security/cacerts
conscrypt=/apex/com.android.conscrypt/cacerts
mount -t tmpfs -o mode=755 tmpfs "\$system"
cp "\$conscrypt"/* "\$system/"
cat > "\$system/$digest.0" <<'PEM'
$(openssl x509 -in "$ca")
PEM
chcon u:object_r:system_security_cacerts_file:s0 "\$system" "\$system"/*
mount --bind "\$system" "\$conscrypt"
EOF
