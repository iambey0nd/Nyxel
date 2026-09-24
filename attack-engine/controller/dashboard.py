import streamlit as st
import pandas as pd
import psycopg2
import os

st.set_page_config(page_title="Attack Engine War Room", layout="wide")

st.title("🛡️ Distributed Attack Engine: Live War Room")
st.write("Real-time monitoring of distributed agents and defense responses.")

# Function to load data from Postgres
def load_data():
    conn = psycopg2.connect(dbname="postgres", user=os.getlogin(), host="localhost")
    df = pd.read_sql_query("SELECT * FROM attack_results ORDER BY timestamp DESC", conn)
    conn.close()
    return df

# Sidebar Metrics
df = load_data()
st.sidebar.header("Live Metrics")
st.sidebar.metric("Total Requests", len(df))
st.sidebar.metric("Cracked Accounts", len(df[df['result'] == 'SUCCESS']))
st.sidebar.metric("Average Latency", f"{round(df['latency_ms'].mean(), 2)} ms")

# Main Charts
col1, col2 = st.columns(2)

with col1:
    st.subheader("Server Latency Over Time")
    # Simple line chart of latency
    st.line_chart(df.set_index('timestamp')['latency_ms'])

with col2:
    st.subheader("Agent Performance")
    # Show which agent is doing the most work
    agent_stats = df['agent_id'].value_counts()
    st.bar_chart(agent_stats)

st.subheader("Raw Attack Logs (Live)")
st.write(df.head(20))

# Auto-refresh logic (Experimental but fun)
if st.button('Refresh Data'):
    st.rerun()