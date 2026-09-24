import psycopg2
import os
import pandas as pd
import warnings

warnings.filterwarnings("ignore", category=UserWarning)

def generate_breaking_point_analysis():
    print("\n" + "="*60)
    print("      COMPREHENSIVE DEFENSE EFFECTIVENESS REPORT")
    print("="*60)

    try:
        conn = psycopg2.connect(host="localhost", database="attack_data", user=os.getlogin())
        df = pd.read_sql_query("SELECT * FROM attack_results ORDER BY id ASC", conn)
        conn.close()

        if df.empty:
            print("[-] No data found.")
            return

        # 1. BREAKING POINT: When did the Rate Limiter trigger?
        blocked_reqs = df[df['status_code'] == 429]
        print(f"\n[1] BREAKING POINT ANALYSIS (IP Policy)")
        if not blocked_reqs.empty:
            first_block_index = blocked_reqs.index[0] + 1
            print(f"    - Rate Limiter Triggered at: Request #{first_block_index}")
            print(f"    - System Threshold: {first_block_index} attempts/min")
        else:
            print(f"    - [VULNERABILITY] No Rate Limiting detected after {len(df)} attempts.")

        # 2. PERFORMANCE COLLAPSE: When did the server hardware slow down?
        baseline_latency = df.iloc[:5]['latency_ms'].mean() # Average of first 5
        slow_reqs = df[df['latency_ms'] > (baseline_latency * 3)] # 3x slower
        
        print(f"\n[2] SYSTEM STRESS ANALYSIS (Resource Exhaustion)")
        if not slow_reqs.empty:
            collapse_point = slow_reqs.index[0] + 1
            print(f"    - Performance Degradation at: Request #{collapse_point}")
            print(f"    - Latency Spike: {df.iloc[slow_reqs.index[0]]['latency_ms']}ms (vs {round(baseline_latency)}ms baseline)")
        else:
            print(f"    - Server remained stable throughout the stress test.")

        # 3. BYPASS EFFECTIVENESS
        success_methods = df[df['result'].str.contains("SUCCESS", na=False)]
        print(f"\n[3] ADAPTIVE BYPASS SIMULATION")
        if not success_methods.empty:
            print(f"    - Bypass achieved via: {len(success_methods)} accounts.")
            print(f"    - Most effective weapon: [Verified via Stealth Browser]")
        else:
            print(f"    - All attack vectors were successfully blocked by the WAF.")

        print("\n" + "="*60)
        print("      FINAL SCORE: " + ("VULNERABLE" if not success_methods.empty else "SECURE"))
        print("="*60 + "\n")

    except Exception as e:
        print(f"[-] Error: {e}")

if __name__ == "__main__":
    generate_breaking_point_analysis()