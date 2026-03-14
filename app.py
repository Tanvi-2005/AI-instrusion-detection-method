from flask import Flask, render_template, jsonify
from flask_cors import CORS
import pandas as pd
import os

app = Flask(__name__)
CORS(app)

# Ensure paths are correct relative to project root
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS_DIR = os.path.join(BASE_DIR, 'logs')

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/stats')
def get_stats():
    """Returns summarized stats for the dashboard."""
    alerts_file = os.path.join(LOGS_DIR, 'alert_history.csv')
    stats_file = os.path.join(LOGS_DIR, 'traffic_stats.csv')
    metrics_file = os.path.join(BASE_DIR, 'models', 'metrics.json')
    blacklist_file = os.path.join(LOGS_DIR, 'blacklist.csv')
    
    total_alerts = 0
    total_packets = 0
    recent_alerts = []
    distribution = {}
    model_metrics = {}
    blocked_count = 0

    if os.path.exists(metrics_file):
        with open(metrics_file, 'r') as f:
            model_metrics = json.load(f)

    if os.path.exists(alerts_file):
        try:
            df_alerts = pd.read_csv(alerts_file)
            total_alerts = len(df_alerts)
            recent_alerts = df_alerts.tail(15).to_dict('records')
            distribution = df_alerts['attack_type'].value_counts().to_dict()
        except:
            pass

    if os.path.exists(stats_file):
        try:
            df_stats = pd.read_csv(stats_file)
            total_packets = len(df_stats) + total_alerts
        except:
            pass
            
    if os.path.exists(blacklist_file):
        try:
            df_block = pd.read_csv(blacklist_file)
            blocked_count = len(df_block)
        except:
            pass

    return jsonify({
        'total_alerts': total_alerts,
        'total_packets': total_packets,
        'recent_alerts': recent_alerts,
        'distribution': distribution,
        'metrics': model_metrics,
        'blocked_count': blocked_count
    })

@app.route('/stats')
def stats_page():
    return render_template('stats.html')

@app.route('/architecture')
def architecture_page():
    return render_template('architecture.html')

if __name__ == '__main__':
    import json
    app.run(debug=True, port=5000, use_reloader=False)
