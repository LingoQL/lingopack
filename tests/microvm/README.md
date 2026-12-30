# Firecracker KVM integration suite

This directory contains the Linux KVM validation harness for the opt-in `microvm` backend. It is intentionally gated: macOS development hosts and Linux runners without `/dev/kvm` report a skip unless `--require` is passed.

## Provision images

1. Build the guest agent for Linux (inside the rootfs it is installed as `/opt/lingopack/guest-init`):

   `cargo build --release --target x86_64-unknown-linux-gnu -p lingopack-microvm-agent`

2. Obtain a Linux kernel image with virtio-blk, ext4 and virtio-vsock support (for example a Firecracker CI kernel; verify its published digest).
3. Build the root filesystem image with `scripts/build-microvm-rootfs.sh --kernel PATH --guest-init target/x86_64-unknown-linux-gnu/release/guest-init --output-dir DIR`. The script exports a base image, installs the agent, builds an ext4 image and writes `SHA256SUMS.txt`.
4. Set `LINGOPACK_FIRECRACKER_BIN`, `LINGOPACK_MICROVM_KERNEL`, `LINGOPACK_MICROVM_ROOTFS`, and `LINGOPACK_MICROVM_GUEST_AGENT=v1` on the KVM runner.

## Run

`python3 tests/microvm/run_kvm_integration.py --binary target/release/lingopack --require`

The suite validates boot/execute/export/verify, disk-quota enforcement, output-flood timeout cleanup, cancellation cleanup, and absence of a guest network interface/host sentinel. It is wired to the manual `KVM microVM integration` workflow for a self-hosted Linux runner with label `kvm`.

KVM boot validation cannot run on macOS. Do not treat the microVM backend as production-ready until this suite passes on the target Linux/KVM infrastructure and the hostile-guest/escape coverage is expanded.