from scapy.all import sniff, IP, TCP, UDP, ICMP
import datetime

def extract_packet_features(packet):
    """
    Extract basic features from a single network packet.
    These features represent the foundational data needed for our ML model.
    """
    # Initialize basic feature dictionary
    features = {
        'src_ip': None,
        'dst_ip': None,
        'protocol': 'Unknown',
        'packet_size': len(packet),
        'src_port': 0,
        'dst_port': 0,
        'flags': ''
    }
    
    # Check if packet has an IP layer
    if IP in packet:
        features['src_ip'] = packet[IP].src
        features['dst_ip'] = packet[IP].dst
        
        # Determine protocol and extract associated ports and flags
        if TCP in packet:
            features['protocol'] = 'TCP'
            features['src_port'] = packet[TCP].sport
            features['dst_port'] = packet[TCP].dport
            features['flags'] = str(packet[TCP].flags)
        elif UDP in packet:
            features['protocol'] = 'UDP'
            features['src_port'] = packet[UDP].sport
            features['dst_port'] = packet[UDP].dport
        elif ICMP in packet:
            features['protocol'] = 'ICMP'

    return features

import random
import time

def simulate_packets(callback, count=0):
    """
    Generates simulated network packets for testing when Npcap is not installed.
    """
    print("\n[!] RUNNING IN SIMULATION MODE (Npcap driver not detected)")
    i = 0
    try:
        while count == 0 or i < count:
            # Generate a realistic-looking feature set
            proto = random.choice(['TCP', 'UDP', 'ICMP'])
            size = random.randint(40, 1500)
            src_p = random.choice([80, 443, 22, 21, 53, random.randint(1024, 65535)])
            dst_p = random.choice([80, 443, 22, 21, 53, random.randint(1024, 65535)])
            
            # Create a mock packet object (dictionary-like) for the callback
            mock_packet = {
                'src_ip': f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
                'dst_ip': f"10.0.0.{random.randint(1, 255)}",
                'protocol': proto.lower(),
                'service': random.choice(['-', 'http', 'dns', 'ftp', 'ssh', 'smtp']),
                'sload': random.uniform(500, 1000000),
                'dload': random.uniform(500, 1000000),
                'packet_size': size,
                'src_port': src_p,
                'dst_port': dst_p,
                'flags': 'PA' if proto == 'TCP' else ''
            }
            
            callback(mock_packet)
            i += 1
            time.sleep(random.uniform(0.1, 0.8)) # Space out packets
    except KeyboardInterrupt:
        pass

def capture_packets(interface=None, packet_count=10, callback=None):
    """
    Capture network packets on a specified interface.
    Attempts real capture first, falls back to simulation if drivers are missing.
    """
    # Define a default print callback if none is provided
    if callback is None:
        def default_callback(pkt):
            print(pkt)
        callback = default_callback

    try:
        if packet_count > 0:
            print(f"Starting packet capture. Listening for {packet_count} packets...")
        # Start sniffing using Scapy
        sniff(iface=interface, prn=callback, count=packet_count, store=False)
    except Exception as e:
        if "winpcap" in str(e).lower() or "libpcap" in str(e).lower():
            simulate_packets(callback, count=packet_count)
        else:
            print(f"Error during packet capture: {e}")

if __name__ == "__main__":
    # Test data collection locally
    capture_packets(packet_count=5)
