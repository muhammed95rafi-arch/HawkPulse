#!/usr/bin/env bash
# HawkPulse installer / bootstrap script.
# Works on Termux (Android) and standard Linux shells.
#
# Usage:
#   bash install.sh
#
set -u

echo "=========================================="
echo "   HawkPulse Installer"
echo "=========================================="

# 1. Detect environment
if command -v termux-info >/dev/null 2>&1 || [ -n "${PREFIX:-}" ] && echo "$PREFIX" | grep -q "com.termux"; then
    echo "[*] Termux environment detected."
    IS_TERMUX=1
else
    IS_TERMUX=0
fi

# 2. Check python3 + pip
if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 not found."
    if [ "$IS_TERMUX" = "1" ]; then
        echo "[*] Installing python via pkg..."
        pkg install -y python
    else
        echo "    Install Python 3.10+ manually and re-run this script."
        exit 1
    fi
fi

if ! python3 -m pip --version >/dev/null 2>&1; then
    echo "[!] pip not found for python3."
    if [ "$IS_TERMUX" = "1" ]; then
        pkg install -y python-pip
    else
        echo "    Install pip manually and re-run this script."
        exit 1
    fi
fi

echo "[*] Python: $(python3 --version)"

# 3. Install dependencies
# Try the editable project install first (pulls exact versions from pyproject.toml).
echo "[*] Installing HawkPulse and its dependencies..."
if python3 -m pip install -e ".[dev]"; then
    echo "[+] Installed via 'pip install -e \".[dev]\"'."
else
    echo "[!] Editable install failed — falling back to installing core packages directly."
    echo "    (Common on Termux when a package needs a C/Rust build step.)"
    python3 -m pip install --upgrade pip
    python3 -m pip install httpx pydantic pyyaml typer rich tldextract dnspython beautifulsoup4
    if [ $? -ne 0 ]; then
        echo "[x] Fallback install also failed. Copy the exact error text and share it —"
        echo "    it's almost always one specific package failing to build, not everything."
        exit 1
    fi
    echo "[+] Core dependencies installed (editable project install was skipped)."
fi

# 4. Bootstrap config files if missing
mkdir -p config
if [ ! -f config/settings.yaml ]; then
    cp config/settings.example.yaml config/settings.yaml
    echo "[+] Created config/settings.yaml from example."
else
    echo "[*] config/settings.yaml already exists — leaving it alone."
fi

if [ ! -f config/scope.json ]; then
    cp config/scope.example.json config/scope.json
    echo "[+] Created config/scope.json from example."
    echo "    >>> EDIT config/scope.json before running any recon/audit command. <<<"
    echo "    >>> Only put hosts you are explicitly authorized to test.         <<<"
else
    echo "[*] config/scope.json already exists — leaving it alone."
fi

mkdir -p outputs/reports outputs/telemetry

echo ""
echo "=========================================="
echo "   Install complete."
echo "=========================================="
echo "Next steps:"
echo "  1. Edit config/scope.json with your authorized in-scope hosts."
echo "  2. Run:  python3 -m hawkpulse.console      (interactive menu)"
echo "     or:   python3 -m hawkpulse.cli --help    (direct CLI commands)"
echo ""
