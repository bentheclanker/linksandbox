#!/bin/sh
# Isolation: the guest may reach the internet (to fetch the link under test)
# but must not open connections to the QEMU host (10.0.2.2). Incoming
# connections are only the host-forwarded localhost ports.
# Replies to those host-forwards go back to 10.0.2.2 and must be allowed
# (ESTABLISHED) — a blanket OUTPUT reject of the gateway would break them.
set -u

for m in ip_tables iptable_filter nf_conntrack xt_conntrack xt_state xt_multiport xt_REJECT ipt_REJECT; do
    modprobe "$m" 2>/dev/null || true
done

iptables -F
iptables -X
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Accept rules first, then drop unmatched INPUT.
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT \
    || iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT \
    || true
for p in 6080 9090 9222; do
    iptables -A INPUT -p tcp --dport "$p" -j ACCEPT
done
iptables -A INPUT -p udp --sport 67 --dport 68 -j ACCEPT || true

# Allow replies (and related) before blocking new connections to the host gateway.
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT \
    || iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT \
    || true
iptables -A OUTPUT -d 10.0.2.2 -m conntrack --ctstate NEW -j REJECT --reject-with icmp-host-unreachable \
    || iptables -A OUTPUT -d 10.0.2.2 -m state --state NEW -j REJECT --reject-with icmp-host-unreachable \
    || iptables -A OUTPUT -d 10.0.2.2 -p tcp --syn -j REJECT --reject-with icmp-host-unreachable \
    || true

iptables -P INPUT DROP
exit 0
