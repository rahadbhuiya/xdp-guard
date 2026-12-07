#!/bin/sh
set -e

# xdp-guard installer
# Installs xdp-guard binary on Linux

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo "${BLUE}=== xdp-guard Linux Kernel eBPF Firewall Installer ===${NC}"

# Check root privileges
if [ "$(id -u)" -ne 0 ]; then
    echo "${RED}Error: xdp-guard must be installed as root to interact with Linux BPF subsystem.${NC}"
    exit 1
fi

# Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
    x86_64)
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    aarch64|arm64)
        echo "${RED}Prebuilt release binaries are currently published for x86_64 only.${NC}"
        echo "On ARM64, build from source: git clone https://github.com/rahadbhuiya/xdp-guard.git && cd xdp-guard && cargo xtask build-ebpf && cargo build --release --locked"
        exit 1
        ;;
    *)
        echo "${RED}Unsupported architecture: $ARCH${NC}"
        exit 1
        ;;
esac

# Download prebuilt release binary (contains embedded eBPF ELF); fallback to source build if inside repo
echo "${BLUE}[*] Fetching latest release binary (with embedded eBPF ELF) from GitHub...${NC}"
LATEST_URL="https://github.com/rahadbhuiya/xdp-guard/releases/latest/download/xdp-guard-${TARGET}.tar.gz"
TMP_DIR=$(mktemp -d)

TAR_NAME="xdp-guard-${TARGET}.tar.gz"
if curl -sSLf "$LATEST_URL" -o "$TMP_DIR/$TAR_NAME" 2>/dev/null; then
    if curl -sSLf "${LATEST_URL}.sha256" -o "$TMP_DIR/${TAR_NAME}.sha256" 2>/dev/null; then
        (cd "$TMP_DIR" && sha256sum -c "${TAR_NAME}.sha256")
    else
        echo "${RED}Checksum file (${LATEST_URL}.sha256) missing; refusing unverified binary download.${NC}"
        rm -rf "$TMP_DIR"
        exit 1
    fi
    tar -xzf "$TMP_DIR/$TAR_NAME" -C "$TMP_DIR"
    install -m 755 "$TMP_DIR/xdp-guard" /usr/local/bin/xdp-guard
    rm -rf "$TMP_DIR"
elif [ -f "Cargo.toml" ] && command -v cargo >/dev/null 2>&1; then
    rm -rf "$TMP_DIR"
    echo "${GREEN}[*] Release archive unavailable; building eBPF + userspace from source...${NC}"
    cargo xtask build-ebpf && cargo build --release --locked
    install -m 755 target/release/xdp-guard /usr/local/bin/xdp-guard
else
    rm -rf "$TMP_DIR"
    echo "${RED}Binary download failed and not inside a source checkout with cargo. See README.md for build instructions.${NC}"
    exit 1
fi

chmod +x /usr/local/bin/xdp-guard
echo "${GREEN}[+] xdp-guard installed successfully at /usr/local/bin/xdp-guard${NC}"
echo ""
echo "Quick Start:"
echo "  xdp-guard attach -i eth0"
echo "  xdp-guard block 198.51.100.24"
echo "  xdp-guard stats"
