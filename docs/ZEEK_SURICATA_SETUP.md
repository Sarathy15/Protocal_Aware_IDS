# Zeek & Suricata Setup Guide (Phase 2)

## Current Host Status (Windows 11)
- **WSL2 Engine**: Installed (`wsl.exe`), **no Linux distribution registered yet**.
- **Zeek**: Not installed locally (Zeek requires Linux/WSL2/macOS).
- **Suricata**: Not installed locally (recommended in WSL2 alongside Zeek).

> **Important:** Only monitor network interfaces you own or have explicit written authorization to monitor.

## Option A — Recommended: Install Ubuntu + Zeek + Suricata in WSL2

1. From an **Administrator PowerShell** prompt:
   ```powershell
   wsl --install -d Ubuntu
   ```
   Restart Windows if prompted and complete Ubuntu user setup.

2. Inside Ubuntu (WSL2), navigate to the project directory and run the setup script:
   ```bash
   cd "/mnt/c/Users/Madava/Downloads/8th sem/TARP/Protocol_Aware_IDS"
   bash scripts/setup_wsl_sensors.sh
   ```

3. Update `.env` in the project root:
   ```env
   USE_WSL_FOR_SENSORS=true
   WSL_DISTRO=Ubuntu
   NETWORK_INTERFACE=eth0
   ZEEK_ENABLED=true
   SURICATA_ENABLED=true
   ```

4. Test manual JSON output to the shared workspace log folders:
   ```bash
   # Zeek (writes JSON conn.log into data/logs/zeek/)
   cd data/logs/zeek && sudo /opt/zeek/bin/zeek -i eth0 ../../../backend/config_files/zeek_local.zeek

   # Suricata (writes eve.json into data/logs/suricata/)
   sudo suricata -c backend/config_files/suricata_ids.yaml -i eth0 -l data/logs/suricata
   ```

## Option B — Replay Authorized PCAP or Existing Logs
Without live root capture, you can still feed genuine Zeek/Suricata JSON logs into:
- `data/logs/zeek/conn.log`
- `data/logs/suricata/eve.json`

Or convert an authorized `.pcap` file offline in WSL2:
```bash
zeek -r traffic.pcap backend/config_files/zeek_local.zeek
suricata -r traffic.pcap -c backend/config_files/suricata_ids.yaml -l data/logs/suricata
```

## Privacy & Research Integrity
- Both `zeek_local.zeek` and `suricata_ids.yaml` disable raw packet payload logging (`payload: no`, `packet: no`, `http-body: no`).
- A Suricata alert is treated as an **informational security event**, NOT definitive proof that a flow is malicious.

