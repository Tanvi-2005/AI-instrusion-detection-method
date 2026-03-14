import streamlit as st
import pandas as pd
import time
import os
import plotly.express as px

# Configuration
st.set_page_config(page_title="IDS Dashboard", layout="wide", page_icon="🛡️")
st.title("🛡️ AI-Powered Intrusion Detection System Live Dashboard")
st.markdown("Real-time monitoring of network traffic and AI-detected threats.")

def load_data():
    """Load the latest traffic logs locally built by the IDS engine."""
    alerts_file = "logs/alert_history.csv"
    stats_file = "logs/traffic_stats.csv"
    
    alerts_df = pd.DataFrame()
    stats_df = pd.DataFrame()
    
    if os.path.exists(alerts_file):
        try:
            alerts_df = pd.read_csv(alerts_file)
        except pd.errors.EmptyDataError:
            pass
            
    if os.path.exists(stats_file):
        try:
            stats_df = pd.read_csv(stats_file)
        except pd.errors.EmptyDataError:
            pass
            
    return alerts_df, stats_df

st.header("Activity Overview")
placeholder = st.empty()

# Streamlit real-time update loop
while True:
    alerts_df, stats_df = load_data()
    
    with placeholder.container():
        # Top Metrics
        col1, col2, col3 = st.columns(3)
        
        total_packets = len(stats_df) + len(alerts_df)
        total_alerts = len(alerts_df)
        
        col1.metric("Total Packets Analyzed", total_packets)
        col2.metric("Total Threats Stopped", total_alerts)
        
        if not alerts_df.empty:
            recent_alert = alerts_df.iloc[-1]['attack_type']
            col3.metric("Latest Threat Class", recent_alert)
        else:
            col3.metric("Latest Threat Class", "Clean", delta="Safe", delta_color="normal")
            
        st.markdown("---")
        
        # Charts and DataFrames
        row1_col1, row1_col2 = st.columns([1, 1])
        
        with row1_col1:
            st.subheader("Recent Alerts (Live)")
            if not alerts_df.empty:
                st.dataframe(alerts_df.tail(15).iloc[::-1], use_container_width=True)
            else:
                st.success("No threats detected so far! Your network is secure.")
        
        with row1_col2:
            st.subheader("Threat Distribution")
            if not alerts_df.empty:
                # Plotly Pie Chart
                fig = px.pie(
                    alerts_df, 
                    names='attack_type', 
                    title='Detected Threats by Category',
                    hole=0.4,
                    color_discrete_sequence=px.colors.sequential.RdBu
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Awaiting alerts to generate distribution charts.")
            
    # Refresh dashboard every 2 seconds
    time.sleep(2)
