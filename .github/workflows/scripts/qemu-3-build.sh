#!/usr/bin/env bash

######################################################################
# Install the prebuilt TrueNAS kernel and OpenZFS release debs in the VM,
# then stage truenas_ros for the test step.
#
# Invoked with the TrueNAS train (master or 26) in the TRAIN environment
# variable.  The kernel image (truenas/linux) and the OpenZFS userland +
# kmod debs (truenas/zfs) are consumed from the rolling <TRAIN>-nightly
# GitHub releases; the OpenZFS modules are prebuilt against that kernel, so
# the VM must reboot into it (qemu-3.5-restart.sh) before the tests can load
# zfs.ko.  truenas_ros itself is Rust with no C of its own and needs no
# ZFS headers to build, so it is compiled in the test step (as root, which
# the ZFS/privileged cases require) after the reboot.
######################################################################

set -eu

TRAIN="${TRAIN:?TRAIN must be set (master or 26)}"

echo "Installing prebuilt TrueNAS kernel + OpenZFS ($TRAIN train) and staging truenas_ros..."

# Load VM info
source /tmp/vm-info.sh

# Wait for cloud-init to finish
echo "Waiting for cloud-init to complete..."
ssh debian@$VM_IP "cloud-init status --wait" || true

# Install rsync in VM first
echo "Installing rsync in VM..."
ssh debian@$VM_IP "sudo apt-get update && sudo apt-get install -y rsync"

# Copy source code to VM (this brings the .github/workflows/scripts helpers
# the remote script calls, e.g. tn-fetch-debs.sh).
echo "Copying source code to VM..."
ssh debian@$VM_IP "mkdir -p ~/truenas_ros"
rsync -az --exclude='.git' --exclude='target/' \
  "$GITHUB_WORKSPACE/" debian@$VM_IP:~/truenas_ros/

# Install the kernel + OpenZFS inside the VM.
echo "Running in-VM kernel/OpenZFS install..."
ssh debian@$VM_IP bash -s "$TRAIN" <<'REMOTE_SCRIPT'
TRAIN="$1"
set -eu
export DEBIAN_FRONTEND=noninteractive

cd ~/truenas_ros

sudo apt-get update

# Packages the VM needs:
#  - build + run the Rust tests: rustup (the compiler comes from it, below),
#    build-essential (rustc shells out to `cc` to link, and openssl-sys's build
#    script compiles C), gdb (core dumps). Trixie's `cargo` used to supply the C
#    toolchain transitively — its rustc Depends on gcc, libc-dev and binutils —
#    but rustup depends on none of that, so name it here.
#  - fetch + verify the releases: curl, jq, ca-certificates.
#  - link the `ws` codec and the kTLS test: pkg-config, libssl-dev. The codec
#    takes its handshake digest from openssl, and the test profile pulls it to
#    put a real TLS peer opposite the kernel-TLS transport. openssl-sys locates
#    the system OpenSSL through pkg-config. Both used to arrive as OpenZFS
#    build dependencies, which is why they outlived the source build here.
# No ZFS dev packages are needed: the OpenZFS debs below bring the zpool/zfs
# userland the tests drive.
sudo apt-get install -y rustup build-essential gdb curl jq ca-certificates \
  pkg-config libssl-dev

# Trixie's own rustc/cargo is 1.85, older than this crate's rust-version, so
# `cargo test` refuses to build anything at all ("rustc 1.85.0 is not supported
# by the following packages"). Install current stable through rustup instead,
# matching what the unprivileged CI job builds with.
#
# The toolchain has to outlive this shell: the test step runs after a reboot,
# as root, over a fresh ssh session, so a per-user ~/.rustup would not be there
# for it. Install into a system-wide RUSTUP_HOME and record that location once,
# in a profile.d drop-in the test step sources (and an interactive debugging
# login picks up for free).
sudo tee /etc/profile.d/rust.sh >/dev/null <<'PROFILE'
export RUSTUP_HOME=/usr/local/rustup
PROFILE
# shellcheck disable=SC1091
. /etc/profile.d/rust.sh
sudo env RUSTUP_HOME="$RUSTUP_HOME" \
  rustup toolchain install stable --profile minimal --no-self-update
sudo env RUSTUP_HOME="$RUSTUP_HOME" rustup default stable

# Debian's rustup package ships no cargo/rustc of its own (it Conflicts with
# the packages that own those names), so put the proxies in place by hand:
# rustup dispatches on argv[0], which makes a symlink named `cargo` the cargo
# proxy. /usr/local/bin is on the default PATH and on sudo's secure_path, so
# the test step reaches them with nothing set but RUSTUP_HOME.
for proxy in cargo rustc rustdoc; do
  sudo ln -sf /usr/bin/rustup "/usr/local/bin/$proxy"
done

# Fetch (and verify) the prebuilt OpenZFS debs and the TrueNAS kernel image
# from their rolling <TRAIN>-nightly releases.
ZFS_MANIFEST="$(.github/workflows/scripts/tn-fetch-debs.sh \
  truenas/zfs "$TRAIN" /tmp/zfs-debs 'openzfs-*')"
KERNEL_MANIFEST="$(.github/workflows/scripts/tn-fetch-debs.sh \
  truenas/linux "$TRAIN" /tmp/tn-kernel 'linux-image-*')"

# The OpenZFS kmod is built against one exact kernel.  The kernel and zfs
# nightlies roll independently, so if the kernel has advanced past the one zfs
# was built against, the prebuilt zfs.ko will not load.  Refuse to proceed on a
# mismatch with a clear message rather than failing later at modprobe time.
ZFS_KREL="$(jq -r '.kernel_release' "$ZFS_MANIFEST")"
RELEASE="$(jq -r '.release' "$KERNEL_MANIFEST")"
# jq prints "null" for a key that isn't there, which would otherwise reach the
# mismatch report below as a real kernel name and send whoever reads it hunting
# a nightly-drift problem that doesn't exist.  Say what actually went wrong: the
# manifest is not the shape this script expects.
for pair in "kernel_release:$ZFS_KREL:$ZFS_MANIFEST" "release:$RELEASE:$KERNEL_MANIFEST"; do
  key="${pair%%:*}"; rest="${pair#*:}"; val="${rest%%:*}"; file="${rest#*:}"
  if [ -z "$val" ] || [ "$val" = "null" ]; then
    echo "FATAL: $file has no usable '.$key' — the release manifest format changed."
    exit 1
  fi
done
if [ "$ZFS_KREL" != "$RELEASE" ]; then
  echo "FATAL: OpenZFS $TRAIN-nightly debs were built against kernel $ZFS_KREL,"
  echo "but truenas/linux $TRAIN-nightly currently publishes kernel $RELEASE."
  echo "The two rolling nightlies are out of sync; the prebuilt zfs.ko cannot"
  echo "load under the mismatched kernel.  This self-heals once the truenas/zfs"
  echo "nightly rebuilds against $RELEASE."
  exit 1
fi
echo "Kernel release: $RELEASE (matches the OpenZFS build kernel)"

# Install the TrueNAS kernel image first, so /lib/modules/$RELEASE exists and
# the modules deb's linux-image-$RELEASE dependency resolves.
echo "Installing TrueNAS kernel image..."
sudo -E apt-get install -y /tmp/tn-kernel/linux-image-*.deb

# Install the OpenZFS userland + kmod debs (the release already excludes
# dkms/dracut).
echo "Installing OpenZFS debs..."
sudo -E apt-get install -y /tmp/zfs-debs/openzfs-*.deb
sudo depmod -a "$RELEASE"

# The prebuilt zfs.ko must have landed under the TrueNAS kernel's modules tree,
# or the post-reboot modprobe will fail.  Fail loudly here instead.
ZFS_KO="$(find "/lib/modules/$RELEASE" -name 'zfs.ko*' -print -quit 2>/dev/null || true)"
if [ -z "$ZFS_KO" ]; then
  echo "FATAL: no zfs.ko under /lib/modules/$RELEASE/ after installing the OpenZFS modules deb"
  echo "Installed zfs.ko paths in /lib/modules:"
  find /lib/modules -name 'zfs.ko*' 2>/dev/null || echo "  (none found)"
  exit 1
fi
echo "Found zfs.ko at: $ZFS_KO"

# Replace the distribution kernel with the TrueNAS kernel so the next boot
# (qemu-3.5-restart.sh) can only use it, and the prebuilt zfs.ko can load.
echo "Removing distribution kernels so the TrueNAS kernel is the default..."
# Let apt remove the running (stock) kernel without aborting.
echo 'linux-base linux-base/removing-running-kernel boolean false' | \
  sudo debconf-set-selections
# TrueNAS kernel packages carry version-free names
# (linux-{image,headers}-truenas-production-amd64), so tell them apart from the
# distribution kernels by name.
STOCK=$(dpkg-query -W -f '${Package}\n' 'linux-image-*' 'linux-headers-*' | \
  grep -v -- truenas || true)
if [ -n "$STOCK" ]; then
  sudo -E apt-get purge -y $STOCK
fi
sudo update-grub

# The TrueNAS kernel must now be the one and only installed kernel.
test -e "/boot/vmlinuz-$RELEASE"
test "$(ls /boot/vmlinuz-* | wc -l)" -eq 1

# Record it for the test step, which asserts the VM actually came back up on
# this kernel.  "Only one kernel is installed" is not the same as "the reboot
# landed on it" — a stale GRUB entry or a failed update-grub would boot
# something else, and the ZFS/statmount/io_uring coverage silently changes.
echo "$RELEASE" > /home/debian/tn-kernel-release

# Sanity-check the Rust toolchain; the tests are built in the test step.
echo "Rust toolchain:"
rustc --version
cargo --version

# Prove it can *link*, not just report a version. The linker comes from a
# different package than the compiler, and a missing `cc` otherwise only
# surfaces at the end of the first real build — after the reboot, in the test
# step, with the ZFS pool already provisioned around it.
probe="$(mktemp -d)"
echo 'fn main() {}' > "$probe/link-probe.rs"
if ! rustc -o "$probe/link-probe" "$probe/link-probe.rs"; then
  echo "FATAL: the Rust toolchain cannot link (cc: $(command -v cc || echo 'not found'))."
  exit 1
fi
rm -rf "$probe"
echo "Toolchain links via $(command -v cc)"

echo "Kernel + OpenZFS installed and truenas_ros staged."
echo "The zfs.ko module loads after the VM restarts into the TrueNAS kernel."
REMOTE_SCRIPT

# Clean cloud-init and poweroff VM (qemu-3.5-restart.sh brings it back up into
# the TrueNAS kernel).
echo "Cleaning cloud-init and powering off VM..."
ssh debian@$VM_IP 'sudo cloud-init clean --logs && sync && sleep 2 && sudo poweroff' &

echo "Install complete, VM shutting down for restart"
