#!/bin/sh
# Only LOG and return to existing policy. OpenWrt fw3 / iptables.
# Usage: sh wan-rules.sh enable|disable|status 4|6 [WAN_DEVICE...]
set -eu
ACTION=${1:-}
FAMILY=${2:-}
[ "$#" -ge 2 ] || { echo "Usage: $0 enable|disable|status 4|6 [WAN_DEVICE...]" >&2; exit 2; }
shift 2
case "$FAMILY" in 4) IPT=iptables;; 6) IPT=ip6tables;; *) exit 2;; esac
CHAIN=F2WANMON
RATE=120/minute
BURST=60

ipt() { "$IPT" -t mangle "$@"; }
check_device() {
    case "$1" in ""|*[!a-zA-Z0-9_.:-]*) echo "Invalid device: $1" >&2; exit 2;; esac
    [ -d "/sys/class/net/$1" ] || { echo "Device missing: $1" >&2; exit 2; }
}
ensure() {
    ipt -C "$@" 2>/dev/null || ipt -A "$@"
}
attach() {
    ipt -C PREROUTING -i "$1" -m conntrack --ctstate NEW --ctdir ORIGINAL -j "$CHAIN" 2>/dev/null ||
        ipt -I PREROUTING 1 -i "$1" -m conntrack --ctstate NEW --ctdir ORIGINAL -j "$CHAIN"
    ipt -C PREROUTING -i "$1" -m conntrack --ctstate INVALID -j "$CHAIN" 2>/dev/null ||
        ipt -I PREROUTING 1 -i "$1" -m conntrack --ctstate INVALID -j "$CHAIN"
}
detach() {
    while ipt -C PREROUTING -i "$1" -m conntrack --ctstate NEW --ctdir ORIGINAL -j "$CHAIN" 2>/dev/null; do
        ipt -D PREROUTING -i "$1" -m conntrack --ctstate NEW --ctdir ORIGINAL -j "$CHAIN"
    done
    while ipt -C PREROUTING -i "$1" -m conntrack --ctstate INVALID -j "$CHAIN" 2>/dev/null; do
        ipt -D PREROUTING -i "$1" -m conntrack --ctstate INVALID -j "$CHAIN"
    done
}
case "$ACTION" in
    enable)
        [ "$#" -gt 0 ] || { echo "Specify the real WAN L3 device explicitly" >&2; exit 2; }
        for dev in "$@"; do check_device "$dev"; done
        ipt -S "$CHAIN" >/dev/null 2>&1 || ipt -N "$CHAIN"
        ensure "$CHAIN" -m conntrack --ctstate NEW -m limit --limit "$RATE" --limit-burst "$BURST" -j LOG --log-prefix "WAN-NEW: "
        ensure "$CHAIN" -m conntrack --ctstate INVALID -m limit --limit "$RATE" --limit-burst "$BURST" -j LOG --log-prefix "WAN-INVALID: "
        for dev in "$@"; do attach "$dev"; done
        ;;
    disable)
        # Remove only our exact rules; no flush of existing firewall chains.
        [ "$#" -gt 0 ] || { echo "Specify the same WAN devices used for enable" >&2; exit 2; }
        for dev in "$@"; do
            case "$dev" in ""|*[!a-zA-Z0-9_.:-]*) exit 2;; esac
            detach "$dev"
        done
        if ipt -S "$CHAIN" >/dev/null 2>&1 &&
           ! ipt -S PREROUTING | grep -q -- "-j $CHAIN$"; then
            # If someone else references this chain, -X fails without changing policy.
            ipt -D "$CHAIN" -m conntrack --ctstate NEW -m limit --limit "$RATE" --limit-burst "$BURST" -j LOG --log-prefix "WAN-NEW: " 2>/dev/null || true
            ipt -D "$CHAIN" -m conntrack --ctstate INVALID -m limit --limit "$RATE" --limit-burst "$BURST" -j LOG --log-prefix "WAN-INVALID: " 2>/dev/null || true
            ipt -X "$CHAIN" || true
        fi
        ;;
    status)
        ipt -nvxL PREROUTING | grep "$CHAIN" || true
        ipt -nvxL "$CHAIN" 2>/dev/null || true
        ;;
    *) exit 2;;
esac
