#!/usr/bin/env bash
# Setup script for installing Zeek and Suricata inside WSL2 (Ubuntu 22.04/24.04).
# Run inside WSL2: bash scripts/setup_wsl_sensors.sh
# Monitor ONLY authorized network interfaces.

set -euo pipefail

echo "=== Installing prerequisites ==="
sudo apt-get update -y
sudo apt-get install -y curl gnupg software-properties-common lsb-release jq

UBUNTU_VERSION="$(lsb_release -rs)"
echo "Detected Ubuntu ${UBUNTU_VERSION}"

echo "=== Installing Suricata (OISF Stable PPA) ==="
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt-get update -y
sudo apt-get install -y suricata
sudo suricata-update || echo "Warning: suricata-update skipped (check network connectivity)."

echo "=== Installing Zeek (OpenSUSE OBS) ==="
echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_${UBUNTU_VERSION}/ /" \
  | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL "https://download.opensuse.org/repositories/security:zeek/xUbuntu_${UBUNTU_VERSION}/Release.key" \
  | gpg --dearmor \
  | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt-get update -y
sudo apt-get install -y zeek-lts || sudo apt-get install -y zeek

if [ -d /opt/zeek/bin ]; then
  echo 'export PATH="/opt/zeek/bin:$PATH"' >> ~/.bashrc
  export PATH="/opt/zeek/bin:$PATH"
fi

echo "=== Verifying installations ==="
command -v zeek && zeek --version || echo "ERROR: zeek not found on PATH"
command -v suricata && suricata --build-info | head -n 5 || echo "ERROR: suricata not found on PATH"
echo "Done. Set USE_WSL_FOR_SENSORS=true and NETWORK_INTERFACE=eth0 in .env."

