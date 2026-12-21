#!/bin/bash
# ZephyrScan Signatures - Installation Script
#
# This script installs the signatures repository and sets up cron jobs
# for automated updates.
#
# Usage:
#   ./install.sh [OPTIONS]
#
# Options:
#   --install-dir DIR    Installation directory (default: /opt/zephyr-scan-signatures)
#   --cron               Install cron job for automatic updates
#   --no-git             Skip git clone (use existing directory)
#   --help               Show this help message

set -euo pipefail

# Default values
INSTALL_DIR="/opt/zephyr-scan-signatures"
INSTALL_CRON=false
SKIP_GIT=false
REPO_URL="https://github.com/zhanfengzeng/zephyr-scan-signatures.git"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --install-dir)
            INSTALL_DIR="$2"
            shift 2
            ;;
        --cron)
            INSTALL_CRON=true
            shift
            ;;
        --no-git)
            SKIP_GIT=true
            shift
            ;;
        --help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --install-dir DIR    Installation directory (default: /opt/zephyr-scan-signatures)"
            echo "  --cron               Install cron job for automatic updates"
            echo "  --no-git             Skip git clone (use existing directory)"
            echo "  --help               Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

echo "ZephyrScan Signatures Installation"
echo "==================================="
echo "Install directory: $INSTALL_DIR"

# Clone repository
if [[ "$SKIP_GIT" == false ]]; then
    if [[ -d "$INSTALL_DIR" ]]; then
        echo "Directory exists, pulling latest..."
        cd "$INSTALL_DIR" && git pull
    else
        echo "Cloning repository..."
        git clone "$REPO_URL" "$INSTALL_DIR"
    fi
else
    echo "Using existing directory: $INSTALL_DIR"
fi

cd "$INSTALL_DIR"

# Install cron job
if [[ "$INSTALL_CRON" == true ]]; then
    echo ""
    echo "Installing cron job..."

    CRON_FILE="/etc/cron.d/zephyr-signatures"

    cat > "$CRON_FILE" << EOF
# ZephyrScan Signatures - Automatic Updates
# Updates every 6 hours
0 */6 * * * root cd $INSTALL_DIR && /usr/bin/python3 scripts/update_signatures.py >> /var/log/zephyr-signatures-update.log 2>&1
EOF

    echo "Cron job installed: $CRON_FILE"
    echo "Log file: /var/log/zephyr-signatures-update.log"
fi

# Initialize hash files if empty
echo ""
echo "Checking hash files..."
for hash_type in md5 sha1 sha256; do
    hash_file="$INSTALL_DIR/hashes/${hash_type}.txt"
    if [[ ! -f "$hash_file" ]]; then
        echo "  Creating $hash_file"
        touch "$hash_file"
    fi
done

# Validate signatures
echo ""
echo "Validating signatures..."
python3 scripts/validate.py --all

echo ""
echo "Installation complete!"
echo ""
echo "Next steps:"
echo "  1. Configure ZephyrScan to use signatures:"
echo "     rules_dir = \"$INSTALL_DIR/yara\""
echo ""
echo "  2. Update signatures manually:"
echo "     python3 scripts/update_signatures.py"
echo ""
echo "  3. Update signatures automatically:"
echo "     $0 --install-dir $INSTALL_DIR --cron"
echo ""
echo "  4. Verify signatures:"
echo "     python3 scripts/validate.py --all"
