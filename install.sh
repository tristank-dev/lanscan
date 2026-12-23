#!/bin/sh
# Instala o lanscan no Kali Linux (ou Kali no WSL). Uso: sudo ./install.sh
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Rode com sudo: sudo ./install.sh"; exit 1; }
cd "$(dirname "$0")"
apt-get update
apt-get install -y python3-rich python3-textual arp-scan nmap nbtscan dnsutils ieee-data \
    traceroute curl openssl netcat-traditional whatweb nikto
install -d /opt/lanscan
install -m 644 lanscan.py lanscan_tui.py /opt/lanscan/
cat > /usr/local/bin/lanscan <<'EOF'
#!/bin/sh
[ "$(id -u)" -eq 0 ] && exec python3 /opt/lanscan/lanscan_tui.py "$@"
exec sudo python3 /opt/lanscan/lanscan_tui.py "$@"
EOF
chmod 755 /usr/local/bin/lanscan
echo "Pronto. Rode: lanscan"
