"""
Credential Stuffing Attack Analyzer
Analyzes attack results and explains why attacks failed or succeeded
"""

import json
import requests
from datetime import datetime
from typing import Dict, List
from collections import Counter
import time


class AttackAnalyzer:
    """Analyzes credential stuffing attack results"""
    
    def __init__(self, target_url: str = "http://localhost:8000"):
        self.target_url = target_url
        self.metrics = None
        self.logs = None
    
    def fetch_data(self):
        """Fetch metrics and logs from target server"""
        try:
            # Get metrics
            response = requests.get(f"{self.target_url}/metrics")
            self.metrics = response.json()
            
            # Get detailed logs
            response = requests.get(f"{self.target_url}/export-logs")
            self.logs = response.json()
            
            return True
        except Exception as e:
            print(f"❌ Error fetching data: {e}")
            print("Make sure the target server is running at", self.target_url)
            return False
    
    def analyze(self):
        """Run complete analysis"""
        print("\n" + "=" * 80)
        print("📊 CREDENTIAL STUFFING ATTACK ANALYSIS REPORT")
        print("=" * 80)
        
        if not self.fetch_data():
            return
        
        if self.metrics.get("summary", {}).get("total_attempts", 0) == 0:
            print("\n⚠️  No attack data found. Run your credential stuffer first!")
            return
        
        self._print_overview()
        self._analyze_success_failure()
        self._analyze_defense_effectiveness()
        self._analyze_timeline()
        self._analyze_attack_pattern()
        self._provide_recommendations()
        
        print("\n" + "=" * 80)
    
    def _print_overview(self):
        """Print high-level overview"""
        summary = self.metrics["summary"]
        percentages = self.metrics["percentages"]
        
        print("\n📈 OVERVIEW")
        print("-" * 80)
        print(f"Total Login Attempts:    {summary['total_attempts']:,}")
        print(f"✅ Successful Logins:    {summary['successful_logins']:,} ({percentages['success_rate']}%)")
        print(f"❌ Failed Logins:        {summary['failed_logins']:,} ({percentages['failure_rate']}%)")
        print(f"🛡️  Blocked by Defense:   {summary['blocked_requests']:,} ({percentages['block_rate']}%)")
        print(f"🌐 Unique IP Addresses:  {summary['unique_ips']}")
        print(f"⏱️  Average Latency:      {summary['avg_latency_ms']:.2f}ms")
    
    def _analyze_success_failure(self):
        """Analyze why attacks succeeded or failed"""
        print("\n🎯 SUCCESS/FAILURE BREAKDOWN")
        print("-" * 80)
        
        attempts = self.logs["login_attempts"]
        
        successful = [a for a in attempts if a["status"] == "SUCCESS"]
        failed = [a for a in attempts if a["status"] == "FAILED"]
        blocked = [a for a in attempts if a["status"] == "BLOCKED"]
        
        # Analyze successful attacks
        if successful:
            print(f"\n✅ SUCCESSFUL ATTACKS ({len(successful)} total)")
            print(f"   • Found {len(set(a['username'] for a in successful))} valid credentials")
            print(f"   • These were weak/leaked passwords that matched the user database")
            print(f"   • Attack succeeded because:")
            print(f"     - Valid username/password combinations were tried")
            print(f"     - Requests were made before rate limiting kicked in")
            
            # Show some examples
            if len(successful) <= 5:
                print(f"\n   Compromised accounts:")
                for attempt in successful[:5]:
                    print(f"   - {attempt['username']} at {attempt['timestamp']}")
        else:
            print(f"\n✅ SUCCESSFUL ATTACKS: 0")
            print(f"   • No valid credentials were found")
            print(f"   • Either the credential list didn't match any users, or all were blocked")
        
        # Analyze failed attacks
        if failed:
            print(f"\n❌ FAILED ATTACKS ({len(failed)} total)")
            print(f"   • Tried {len(set(a['username'] for a in failed))} different usernames")
            print(f"   • Attack failed because:")
            print(f"     - Wrong password for existing usernames")
            print(f"     - Username doesn't exist in the database")
            print(f"     - Credentials from breach lists didn't match")
        
        # Analyze blocked attacks
        if blocked:
            print(f"\n🛡️  BLOCKED ATTACKS ({len(blocked)} total)")
            print(f"   • Rate limiter activated and blocked these requests")
            print(f"   • Attack was detected and stopped because:")
            print(f"     - Too many requests from same IP address")
            print(f"     - Exceeded {self.metrics['defense']['rate_limit']}")
            print(f"     - Defense system is working correctly")
    
    def _analyze_defense_effectiveness(self):
        """Analyze how well defenses performed"""
        print("\n🛡️  DEFENSE EFFECTIVENESS ANALYSIS")
        print("-" * 80)
        
        defense = self.metrics["defense"]
        attempts = self.logs["login_attempts"]
        defense_events = self.logs["defense_events"]
        
        if not defense["rate_limiting_enabled"]:
            print("⚠️  WARNING: Rate limiting is DISABLED")
            print("   The target is completely vulnerable to credential stuffing!")
            return
        
        print(f"✓ Rate Limiting: ENABLED")
        print(f"  Configuration: {defense['rate_limit']}")
        print(f"  Total Activations: {defense['defense_activations']}")
        
        if defense["defense_activations"] > 0:
            # Find when defense first activated
            first_block = next(a for a in attempts if a["status"] == "BLOCKED")
            first_attempt = attempts[0]
            
            first_block_time = datetime.fromisoformat(first_block["timestamp"])
            first_attempt_time = datetime.fromisoformat(first_attempt["timestamp"])
            detection_delay = (first_block_time - first_attempt_time).total_seconds()
            
            print(f"\n📊 Defense Performance:")
            print(f"  ⏱️  Detection Delay: {detection_delay:.2f} seconds")
            print(f"     (Time from first request to first block)")
            
            # Find how many requests before blocking
            block_index = attempts.index(first_block)
            print(f"  🔢 Requests Before Block: {block_index + 1}")
            
            # Calculate block rate over time
            total_after_first_block = len(attempts) - block_index
            blocked_after = sum(1 for a in attempts[block_index:] if a["status"] == "BLOCKED")
            block_effectiveness = (blocked_after / total_after_first_block * 100) if total_after_first_block > 0 else 0
            
            print(f"  ✋ Block Effectiveness: {block_effectiveness:.1f}%")
            print(f"     (% of requests blocked after defense activation)")
            
            if block_effectiveness < 80:
                print(f"\n  ⚠️  WARNING: Block effectiveness is low!")
                print(f"     Some requests are still getting through after defense activation")
                print(f"     Possible reasons:")
                print(f"     - Attacker is using multiple IP addresses")
                print(f"     - Rate limit window is too generous")
                print(f"     - Attacker is timing requests just under the limit")
            else:
                print(f"\n  ✅ Defense is performing well!")
                print(f"     Most attacks are being blocked after initial detection")
        else:
            print(f"\n⚠️  Defense never activated!")
            print(f"   Possible reasons:")
            print(f"   - Attack rate was too slow (under the rate limit threshold)")
            print(f"   - Total requests were less than the rate limit")
            print(f"   - Attack was too short in duration")
    
    def _analyze_timeline(self):
        """Analyze attack timeline"""
        print("\n⏰ ATTACK TIMELINE")
        print("-" * 80)
        
        attempts = self.logs["login_attempts"]
        
        if len(attempts) < 2:
            print("Not enough data for timeline analysis")
            return
        
        first = datetime.fromisoformat(attempts[0]["timestamp"])
        last = datetime.fromisoformat(attempts[-1]["timestamp"])
        duration = (last - first).total_seconds()
        
        print(f"Attack Duration: {duration:.2f} seconds")
        print(f"Average Request Rate: {len(attempts) / duration:.2f} requests/second")
        
        # Find phases of attack
        print(f"\nAttack Phases:")
        
        # Phase 1: Before blocking
        first_block_idx = next((i for i, a in enumerate(attempts) if a["status"] == "BLOCKED"), len(attempts))
        pre_block = attempts[:first_block_idx]
        
        if pre_block:
            phase1_duration = (
                datetime.fromisoformat(pre_block[-1]["timestamp"]) - 
                datetime.fromisoformat(pre_block[0]["timestamp"])
            ).total_seconds() if len(pre_block) > 1 else 0
            
            print(f"\n  Phase 1: Initial Attack (Undetected)")
            print(f"    Duration: {phase1_duration:.2f}s")
            print(f"    Requests: {len(pre_block)}")
            print(f"    Status: Defenses not yet activated")
        
        # Phase 2: After blocking starts
        post_block = attempts[first_block_idx:]
        if post_block:
            phase2_duration = (
                datetime.fromisoformat(post_block[-1]["timestamp"]) - 
                datetime.fromisoformat(post_block[0]["timestamp"])
            ).total_seconds() if len(post_block) > 1 else 0
            
            blocked_count = sum(1 for a in post_block if a["status"] == "BLOCKED")
            
            print(f"\n  Phase 2: Defense Active")
            print(f"    Duration: {phase2_duration:.2f}s")
            print(f"    Requests: {len(post_block)}")
            print(f"    Blocked: {blocked_count} ({blocked_count/len(post_block)*100:.1f}%)")
    
    def _analyze_attack_pattern(self):
        """Analyze the pattern of attack"""
        print("\n🔍 ATTACK PATTERN ANALYSIS")
        print("-" * 80)
        
        attempts = self.logs["login_attempts"]
        
        # Count unique usernames tried
        usernames = [a["username"] for a in attempts]
        unique_usernames = len(set(usernames))
        
        print(f"Unique Usernames Attempted: {unique_usernames}")
        print(f"Total Attempts: {len(attempts)}")
        print(f"Retry Rate: {len(attempts) / unique_usernames:.2f} attempts per username")
        
        # Analyze IP distribution
        ips = [a["client_ip"] for a in attempts]
        ip_counts = Counter(ips)
        
        print(f"\nIP Address Distribution:")
        print(f"  Unique IPs: {len(ip_counts)}")
        
        if len(ip_counts) == 1:
            print(f"  ⚠️  Single source attack (all from {list(ip_counts.keys())[0]})")
            print(f"     This makes rate limiting very effective!")
        else:
            print(f"  ✓ Distributed attack across {len(ip_counts)} IPs")
            print(f"     This can bypass simple IP-based rate limiting")
            for ip, count in ip_counts.most_common(3):
                print(f"     - {ip}: {count} requests")
        
        # Analyze request timing
        if len(attempts) > 1:
            timestamps = [datetime.fromisoformat(a["timestamp"]) for a in attempts]
            intervals = [(timestamps[i+1] - timestamps[i]).total_seconds() 
                        for i in range(len(timestamps)-1)]
            
            avg_interval = sum(intervals) / len(intervals)
            min_interval = min(intervals)
            max_interval = max(intervals)
            
            print(f"\nRequest Timing:")
            print(f"  Average interval: {avg_interval:.3f}s")
            print(f"  Fastest interval: {min_interval:.3f}s")
            print(f"  Slowest interval: {max_interval:.3f}s")
            
            # Determine attack speed
            if avg_interval < 0.1:
                print(f"  🚀 Very fast attack (likely automated)")
            elif avg_interval < 1:
                print(f"  ⚡ Fast attack (clearly automated)")
            elif avg_interval < 5:
                print(f"  🐌 Slow attack (trying to avoid detection)")
            else:
                print(f"  🕐 Very slow attack (stealth mode)")
    
    def _provide_recommendations(self):
        """Provide recommendations based on analysis"""
        print("\n💡 RECOMMENDATIONS")
        print("-" * 80)
        
        summary = self.metrics["summary"]
        defense = self.metrics["defense"]
        
        recommendations = []
        
        # Check if defense was effective
        if summary["blocked_requests"] == 0:
            recommendations.append(
                "⚠️  CRITICAL: No requests were blocked!\n"
                "   - Attack rate was likely too slow for current rate limit\n"
                "   - Consider lowering the rate limit threshold\n"
                "   - Consider adding behavioral analysis (timing patterns)"
            )
        elif summary["blocked_requests"] < summary["total_attempts"] * 0.5:
            recommendations.append(
                "⚠️  WARNING: Less than 50% of requests were blocked\n"
                "   - Rate limiting may be too lenient\n"
                "   - Consider tightening rate limits\n"
                "   - Consider adding progressive delays"
            )
        
        # Check if any credentials were compromised
        if summary["successful_logins"] > 0:
            recommendations.append(
                "🚨 ALERT: Credentials were compromised!\n"
                "   - Some usernames had weak passwords that matched breach lists\n"
                "   - Implement password strength requirements\n"
                "   - Force password resets for affected accounts\n"
                "   - Consider implementing additional auth factors (2FA/MFA)"
            )
        
        # Check IP distribution
        ips = [a["client_ip"] for a in self.logs["login_attempts"]]
        if len(set(ips)) > 5:
            recommendations.append(
                "⚠️  Distributed attack detected\n"
                "   - Attack came from multiple IP addresses\n"
                "   - Simple IP rate limiting may not be enough\n"
                "   - Consider implementing:\n"
                "     • Account-based rate limiting (per username)\n"
                "     • CAPTCHA after N failed attempts\n"
                "     • Device fingerprinting"
            )
        
        # Check detection delay
        first_block = next((a for a in self.logs["login_attempts"] if a["status"] == "BLOCKED"), None)
        if first_block:
            first_attempt = self.logs["login_attempts"][0]
            detection_delay = (
                datetime.fromisoformat(first_block["timestamp"]) - 
                datetime.fromisoformat(first_attempt["timestamp"])
            ).total_seconds()
            
            if detection_delay > 10:
                recommendations.append(
                    f"⚠️  Slow detection (took {detection_delay:.1f}s to block)\n"
                    "   - Attacker had significant time before being blocked\n"
                    "   - Consider lowering rate limit threshold\n"
                    "   - Consider implementing real-time anomaly detection"
                )
        
        if not recommendations:
            recommendations.append(
                "✅ Defenses performed well!\n"
                "   - Most attacks were blocked\n"
                "   - No credentials were compromised\n"
                "   - Continue monitoring for new attack patterns"
            )
        
        for i, rec in enumerate(recommendations, 1):
            print(f"\n{i}. {rec}")
    
    def generate_report(self, output_file: str = None):
        """Generate detailed report file"""
        if output_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"attack_analysis_{timestamp}.json"
        
        report = {
            "timestamp": datetime.now().isoformat(),
            "metrics": self.metrics,
            "logs": self.logs,
            "analysis": {
                "total_attempts": self.metrics["summary"]["total_attempts"],
                "success_rate": self.metrics["percentages"]["success_rate"],
                "block_rate": self.metrics["percentages"]["block_rate"],
            }
        }
        
        with open(output_file, "w") as f:
            json.dump(report, f, indent=2)
        
        print(f"\n💾 Detailed report saved to: {output_file}")


def main():
    """Main entry point"""
    print("\n🔍 Credential Stuffing Attack Analyzer")
    print("Connecting to target server...\n")
    
    analyzer = AttackAnalyzer()
    analyzer.analyze()
    
    # Offer to save report
    response = input("\n💾 Save detailed report? (y/n): ").strip().lower()
    if response == 'y':
        analyzer.generate_report()
    
    print("\n✅ Analysis complete!\n")


if __name__ == "__main__":
    main()
