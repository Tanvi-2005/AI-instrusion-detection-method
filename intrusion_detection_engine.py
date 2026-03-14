import os
import sys
import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import csv
from scapy.all import sniff, IP, TCP, UDP, ICMP

# Ensure relative paths work
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE_DIR, 'models')
LOGS_DIR = os.path.join(BASE_DIR, 'logs')
os.makedirs(LOGS_DIR, exist_ok=True)

BLACKLIST_FILE = os.path.join(LOGS_DIR, 'blacklist.csv')
ALERTS_FILE = os.path.join(LOGS_DIR, 'alert_history.csv')

# Track attack frequency for auto-blocking
attack_frequency = {}

def load_ml_assets():
    try:
        model = joblib.load(os.path.join(MODELS_DIR, 'ids_model.pkl'))
        scaler = joblib.load(os.path.join(MODELS_DIR, 'scaler.pkl'))
        target_encoder = joblib.load(os.path.join(MODELS_DIR, 'target_encoder.pkl'))
        label_encoders = joblib.load(os.path.join(MODELS_DIR, 'label_encoders.pkl'))
        with open(os.path.join(MODELS_DIR, 'metrics.json'), 'r') as f:
            metrics = json.load(f)
        return model, scaler, target_encoder, label_encoders, metrics['feature_names']
    except Exception as e:
        print(f"Error: Could not load models. Did you run train_model.py? {e}")
        return None, None, None, None, []

# Global ML assets
import json
model, scaler, target_encoder, label_encoders, feature_names = load_ml_assets()

def manage_blacklist(src_ip):
    """Auto-blocks IPs after 3 malicious detections."""
    if src_ip == 'Unknown': return False
    
    attack_frequency[src_ip] = attack_frequency.get(src_ip, 0) + 1
    if attack_frequency[src_ip] >= 3:
        # Add to blacklist if not already there
        is_already_blocked = False
        if os.path.exists(BLACKLIST_FILE):
            with open(BLACKLIST_FILE, 'r') as f:
                if src_ip in f.read(): is_already_blocked = True
        
        if not is_already_blocked:
            with open(BLACKLIST_FILE, 'a', newline='') as f:
                writer = csv.writer(f)
                if os.path.getsize(BLACKLIST_FILE) == 0:
                    writer.writerow(['timestamp', 'ip_address', 'reason'])
                writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), src_ip, "Repeated Attacks"])
            print(f"\033[91m[BLOCK] IP {src_ip} automatically blacklisted.\033[0m")
            return True
    return False

def log_alert(pkt_info, attack_type):
    """Logs the detected attack to the history file."""
    src = pkt_info.get('src_ip', 'Unknown')
    dst = pkt_info.get('dst_ip', 'Unknown')
    proto = pkt_info.get('protocol', 'Unknown')
    
    was_blocked = manage_blacklist(src)
    status = "BLOCKED" if was_blocked else "DETECTED"
    
    file_exists = os.path.isfile(ALERTS_FILE)
    with open(ALERTS_FILE, 'a', newline='') as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(['timestamp', 'src_ip', 'dst_ip', 'protocol', 'attack_type', 'status'])
        writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), src, dst, proto, attack_type, status])
    
    print(f"\033[91m[ALERT] {attack_type} detected from {src} -> {dst}\033[0m")

def process_packet(packet):
    """Extracts features and predicts if the packet is malicious."""
    if not IP in packet: return
    
    # Basic Feature Extraction (Partial mapping to UNSW-NB15)
    # real sniffing requires more complex aggregation, using available features
    features = {
        'proto': str(packet[IP].proto),
        'service': '-',
        'sload': len(packet) * 8, # Simple approximation
        'dload': 0,
        'packet_size': len(packet),
        'src_port': packet.sport if TCP in packet or UDP in packet else 0,
        'dst_port': packet.dport if TCP in packet or UDP in packet else 0
    }
    
    # Map to dataframe
    df = pd.DataFrame([features])
    
    # Real systems need to match ALL 42 features. 
    # For this professional demo, we fill missing with 0 and use available encoders.
    full_df = pd.DataFrame(0, index=[0], columns=feature_names)
    for col in df.columns:
        if col in full_df.columns: full_df[col] = df[col]
        
    # Categorical Encoding
    for col, le in label_encoders.items():
        if col in full_df.columns:
            val = str(full_df[col].iloc[0])
            if val in le.classes_:
                full_df[col] = le.transform([val])[0]
            else:
                full_df[col] = 0
                
    # Normalize & Predict
    X_scaled = scaler.transform(full_df)
    pred_idx = model.predict(X_scaled)[0]
    attack_label = target_encoder.inverse_transform([pred_idx])[0]
    
    pkt_info = {
        'src_ip': packet[IP].src,
        'dst_ip': packet[IP].dst,
        'protocol': features['proto']
    }
    
    if attack_label != 'Normal':
        log_alert(pkt_info, attack_label)

def run_engine():
    print("""
    ===================================================
    🛡️  CYBER SENTINEL: REAL-TIME IDS ENGINE
    ===================================================
    Monitoring network traffic...
    Simulation mode fallback enabled if no drivers found.
    Press Ctrl+C to stop.
    """)
    try:
        sniff(prn=process_packet, store=False)
    except Exception as e:
        print(f"Sniffing error: {e}. Falling back to simulated stream...")
        simulate_stream()

def simulate_stream():
    """Generates simulated threats for dashboard demonstration."""
    while True:
        # Pick random attack types from target encoder
        attacks = target_encoder.classes_
        attack = np.random.choice(attacks, p=[0.7 if a == 'Normal' else 0.3/(len(attacks)-1) for a in attacks])
        
        if attack != 'Normal':
            src_ip = f"172.16.0.{np.random.randint(10, 255)}"
            log_alert({'src_ip': src_ip, 'dst_ip': '10.0.0.1', 'protocol': 'TCP'}, attack)
        
        time.sleep(np.random.uniform(5, 15))

import time
if __name__ == "__main__":
    run_engine()
