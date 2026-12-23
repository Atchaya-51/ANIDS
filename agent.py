
"""
Optional local metadata agent.
Use ONLY on a network you own or have explicit permission to monitor.
It records packet metadata only; it does not save packet payloads.
"""
import os, time, requests
from scapy.all import sniff, IP, TCP, UDP

SERVER = os.getenv("ANIDS_SERVER", "http://127.0.0.1:5000")
TOKEN = os.getenv("ANIDS_AGENT_TOKEN", "")
IFACE = os.getenv("ANIDS_INTERFACE") or None

def handle(pkt):
    if IP not in pkt:
        return
    proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else str(pkt[IP].proto))
    event = {
        "timestamp": float(pkt.time), "protocol": proto,
        "packet_length": int(len(pkt)), "src_ip": pkt[IP].src, "dst_ip": pkt[IP].dst,
        "src_port": int(pkt.sport) if TCP in pkt or UDP in pkt else 0,
        "dst_port": int(pkt.dport) if TCP in pkt or UDP in pkt else 0
    }
    try:
        requests.post(SERVER.rstrip("/") + "/api/live-event", json=event,
                      headers={"X-ANIDS-TOKEN": TOKEN}, timeout=3)
    except requests.RequestException:
        pass

if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("Set ANIDS_AGENT_TOKEN to the same secret configured on the server.")
    print("ANIDS metadata agent started. Stop with Ctrl+C.")
    sniff(iface=IFACE, prn=handle, store=False)
