#!/bin/bash
# Return vmnet2 to an ISOLATED HOST-ONLY network on 192.168.100.0/24,
# matching the documented capstone methodology:
#   - NAT disabled  -> no path out of the lab
#   - DHCP left on  -> no VM can be stranded, but the dead default-route
#                      option is removed so clients stop learning a gateway
#   - host adapter  -> 192.168.100.1 (Mac can reach the VMs again)
#
# Run with ALL LAB VMs POWERED OFF, otherwise the host adapter cannot be
# re-addressed:  sudo bash isolate-vmnet2.sh
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "must run as root:  sudo bash $0"; exit 1; }

P="/Library/Preferences/VMware Fusion"
CLI="/Applications/VMware Fusion.app/Contents/Library/vmnet-cli"
STAMP="$(date +%Y%m%d-%H%M%S)"

[ -x "$CLI" ] || { echo "vmnet-cli not found at $CLI"; exit 1; }

running=$("/Applications/VMware Fusion.app/Contents/Public/vmrun" list | head -1)
echo "==> $running"
case "$running" in
  "Total running VMs: 0") ;;
  *) echo "    WARNING: VMs are still running. NAT will be disabled, but the"
     echo "    host adapter will likely keep its old address. Power them off"
     echo "    and re-run to get bridge101 onto 192.168.100.1." ;;
esac

echo "==> backup -> $P/.soc-backup-$STAMP"
mkdir -p "$P/.soc-backup-$STAMP/vmnet2"
cp "$P/networking" "$P/.soc-backup-$STAMP/networking"
for f in nat.conf dhcpd.conf; do
  [ -f "$P/vmnet2/$f" ] && cp "$P/vmnet2/$f" "$P/.soc-backup-$STAMP/vmnet2/$f"
done

echo "==> stopping vmnet services"
"$CLI" --stop || true

echo "==> disabling NAT on vmnet2"
sed -i '' 's/^answer VNET_2_NAT yes$/answer VNET_2_NAT no/' "$P/networking"

echo "==> removing the now-dead default-route option from DHCP"
sed -i '' 's/^\([[:space:]]*\)option routers 192\.168\.100\.2;/\1# option routers removed: lab is isolated/' \
  "$P/vmnet2/dhcpd.conf"

echo "==> reconfiguring and starting vmnet services"
"$CLI" --configure
"$CLI" --start

echo
echo "==> verification"
grep -H "VNET_2_NAT" "$P/networking" | sed 's/^/    /'
grep -H "option routers" "$P/vmnet2/dhcpd.conf" | sed 's/^/    /' || echo "    (no routers option — good)"
echo "    host adapter:"
ifconfig | awk '/^[a-z]/{i=$1} /inet /{print "      " i " " $2}' | grep '192\.168\.100\.' \
  || echo "      not on 192.168.100.x (power the VMs off and re-run)"
echo "    vmnet-natd processes still alive:"
pgrep -fl vmnet-natd | sed 's/^/      /' || echo "      none"
echo
echo "Isolation proof for the report, from any lab VM:"
echo "  ping -c2 192.168.100.10   # peer reachable"
echo "  ping -c2 1.1.1.1          # MUST fail: 'Network is unreachable'"
