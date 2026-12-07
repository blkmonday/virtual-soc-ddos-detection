#!/bin/bash
# Re-point VMware Fusion's vmnet2 from 192.168.144.0/24 to 192.168.100.0/24,
# restoring the Virtual SOC lab's addressing on this Mac:
#   host adapter  192.168.100.1      NAT gateway  192.168.100.2
#   WebServer-VM  192.168.100.10     SOC-VM       192.168.100.20
#
# Safe to run with the VMs powered on: stopping the vmnet services drops the
# guests' link, and it returns on the new subnet when they restart.
#
# Run:  sudo bash fix-vmnet2.sh
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "must run as root:  sudo bash $0"; exit 1; }

P="/Library/Preferences/VMware Fusion"
CLI="/Applications/VMware Fusion.app/Contents/Library/vmnet-cli"
STAMP="$(date +%Y%m%d-%H%M%S)"
OLD='192\.168\.144\.'
NEW='192.168.100.'

[ -x "$CLI" ] || { echo "vmnet-cli not found at $CLI"; exit 1; }
grep -q "VNET_2_HOSTONLY_SUBNET 192.168.144.0" "$P/networking" || {
  echo "vmnet2 is not on 192.168.144.0 -- already changed? aborting."; exit 1; }

echo "==> backup -> $P/.soc-backup-$STAMP"
mkdir -p "$P/.soc-backup-$STAMP/vmnet2"
cp "$P/networking" "$P/.soc-backup-$STAMP/networking"
for f in nat.conf dhcpd.conf; do
  [ -f "$P/vmnet2/$f" ] && cp "$P/vmnet2/$f" "$P/.soc-backup-$STAMP/vmnet2/$f"
done

echo "==> stopping vmnet services"
"$CLI" --stop || true

echo "==> rewriting 192.168.144.x -> 192.168.100.x"
sed -i '' "s/$OLD/$NEW/g" "$P/networking"
for f in nat.conf dhcpd.conf; do
  [ -f "$P/vmnet2/$f" ] && sed -i '' "s/$OLD/$NEW/g" "$P/vmnet2/$f"
done

echo "==> reconfiguring and starting vmnet services"
"$CLI" --configure
"$CLI" --start

echo
echo "==> verification"
grep -H "VNET_2_HOSTONLY_SUBNET" "$P/networking"   | sed 's/^/    /'
grep -HE "^[[:space:]]*ip = " "$P/vmnet2/nat.conf" | sed 's/^/    /'
grep -HE "option routers 192" "$P/vmnet2/dhcpd.conf" | sed 's/^/    /'
echo "    host adapter on the lab subnet:"
ifconfig | awk '/^[a-z]/{i=$1} /inet /{print "      " i " " $2}' | grep '192\.168\.100\.' \
  || echo "      WARNING: none yet -- check: $CLI --status"
echo
echo "Next, inside WebServer-VM and SOC-VM:"
echo "  sudo sed -i 's/192\\.168\\.100\\.1\$/192.168.100.2/' /etc/netplan/*.yaml"
echo "  sudo netplan apply && ip r && ping -c2 192.168.100.2"
