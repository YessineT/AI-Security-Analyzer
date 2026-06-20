import json
import datetime
from collections import Counter

from log_generator import generate_logs
from log_parser import parse_log_file, flag_suspicious
from threat_analyzer import analyze_threats


def generate_report(all_entries, threats):
    """Generate a structured threat intelligence report."""
    severity_dist = Counter()
    attack_types = Counter()
    attacker_ips = Counter()

    for threat in threats:
        severity = threat.get("severity", 0)
        if severity >= 9:
            severity_dist["critical"] += 1
        elif severity >= 7:
            severity_dist["high"] += 1
        elif severity >= 4:
            severity_dist["medium"] += 1
        else:
            severity_dist["low"] += 1

        attack_types[threat.get("attack_type", "Unknown")] += 1

        # Extract IP from log_entry if present
        log_entry = threat.get("log_entry", "")
        if "[" in log_entry and "]" in log_entry:
            ip = log_entry.split("[")[1].split("]")[0]
            attacker_ips[ip] += 1

    report = {
        "report_metadata": {
            "generated_at": datetime.datetime.now().isoformat(),
            "analyzer_version": "1.0.0",
            "total_logs_analyzed": len(all_entries),
            "threats_detected": len(threats)
        },
        "summary": {
            "severity_distribution": dict(severity_dist),
            "attack_type_breakdown": dict(attack_types),
            "top_attacker_ips": dict(attacker_ips.most_common(5))
        },
        "threats": threats
    }

    return report

def generate_firewall_rules(reports):
    """Generate firewall rules based on the threat intelligence report."""
    rules = []
    rules.append("# Auto-generated Firewall Rules")
    rules.append(f"# Generated: {reports['report_metadata']['generated_at']}")
    rules.append(f"# Based on {reports['report_metadata']['threats_detected']} detected threats")
    rules.append("")

    blocked_ips = set()
    sql_patterns = set()
    has_traversal = False

    for threat in reports["threats"]:
        severity = threat.get("severity", 0)
        attack_type = threat.get("attack_type", "")
        log_entry = threat.get("log_entry", "")

        if "[" in log_entry and "]" in log_entry:
            ip = log_entry.split("[")[1].split("]")[0]

            if severity >= 7:
                blocked_ips.add(ip)
        
        if "sql" in attack_type.lower():
            sql_patterns.add(log_entry)

        if "directory" in attack_type.lower() or "traversal" in attack_type.lower():
            has_traversal = True

    # Section 1: IP Block Rules (iptables format)
    if blocked_ips:
        rules.append("# " + "=" * 50)
        rules.append("# SECTION 1: IP Block Rules (iptables)")
        rules.append("# Blocks IPs associated with high-severity threats")
        rules.append("# " + "=" * 50)
        rules.append("")
        for ip in sorted(blocked_ips):
            rules.append(f"# Threat severity >= 7 detected from this IP")
            rules.append(f"iptables -A INPUT -s {ip} -j DROP")
            rules.append("")
    
    # Section 2: WAF Rules for SQL Injection (ModSecurity format)
    if sql_patterns:
        rules.append("# " + "=" * 50)
        rules.append("# SECTION 2: WAF Rules - SQL Injection (ModSecurity)")
        rules.append("# Blocks common SQL injection patterns in request URI")
        rules.append("# " + "=" * 50)
        rules.append("")
        rules.append("# Rule: Block SQL injection keywords in URI")
        rules.append('SecRule REQUEST_URI "@rx (?i)(union\\s+select|or\\s+1\\s*=\\s*1|drop\\s+table|;\\s*select|information_schema)" \\')
        rules.append('    "id:1001,\\')
        rules.append('    phase:1,\\')
        rules.append('    deny,\\')
        rules.append('    status:403,\\')
        rules.append('    log,\\')
        rules.append("    msg:'SQL Injection attempt detected',\\")
        rules.append("    tag:'attack-sqli',\\")
        rules.append("    tag:'OWASP_CRS',\\")
        rules.append("    severity:'CRITICAL'\"")
        rules.append("")

    # Section 3: Nginx rules for directory traversal
    if has_traversal:
        rules.append("# " + "=" * 50)
        rules.append("# SECTION 3: Nginx Rules - Directory Traversal")
        rules.append("# Denies access to paths containing traversal patterns")
        rules.append("# " + "=" * 50)
        rules.append("")
        rules.append("# Add to nginx server block:")
        rules.append("location ~* \\.\\./ {")
        rules.append("    deny all;")
        rules.append("    return 403;")
        rules.append("}")
        rules.append("")

    # Write to file
    output_file = "firewall_rules.txt"
    with open(output_file, "w") as f:
        f.write("\n".join(rules))

    # Print summary
    total_rules = len(blocked_ips) + (1 if sql_patterns else 0) + (1 if has_traversal else 0)
    total_threats = reports["report_metadata"]["threats_detected"]
    mitigated = len(blocked_ips) + len(sql_patterns) + (1 if has_traversal else 0)
    coverage = min(100, int((mitigated / max(total_threats, 1)) * 100))

    print(f"\n  FIREWALL RULES GENERATED:")
    print(f"    - IP block rules: {len(blocked_ips)}")
    print(f"    - WAF rules (SQL injection): {1 if sql_patterns else 0}")
    print(f"    - Nginx rules (traversal): {1 if has_traversal else 0}")
    print(f"    - Total rules: {total_rules}")
    print(f"    - Estimated threat coverage: {coverage}%")
    print(f"    - Saved to: {output_file}")

    return output_file

def print_summary(report):
    """Print a formatted summary to the console."""
    meta = report["report_metadata"]
    summary = report["summary"]

    print("\n" + "=" * 60)
    print("  AI SECURITY LOG ANALYSIS - THREAT REPORT")
    print("=" * 60)
    print(f"\n  Analysis Time: {meta['generated_at']}")
    print(f"  Total Logs Processed: {meta['total_logs_analyzed']}")
    print(f"  Threats Detected: {meta['threats_detected']}")

    print("\n  SEVERITY DISTRIBUTION:")
    for level in ["critical", "high", "medium", "low"]:
        count = summary["severity_distribution"].get(level, 0)
        bar = "#" * count
        print(f"    {level.upper():10s} | {bar} ({count})")

    print("\n  ATTACK TYPES:")
    for attack_type, count in summary["attack_type_breakdown"].items():
        print(f"    - {attack_type}: {count}")

    print("\n  TOP ATTACKER IPs:")
    for ip, count in summary["top_attacker_ips"].items():
        print(f"    - {ip}: {count} threats")

    print("\n  MITRE ATT&CK TECHNIQUES OBSERVED:")
    techniques = set()
    for threat in report["threats"]:
        tid = threat.get("mitre_technique_id", "")
        tname = threat.get("mitre_technique_name", "")
        if tid:
            techniques.add(f"{tid} - {tname}")
    for tech in sorted(techniques):
        print(f"    - {tech}")

    print("\n" + "=" * 60)
    print("  Full report saved to: threat_report.json")
    print("=" * 60 + "\n")

def main():
    """Run the complete security log analysis pipeline."""
    print("AI Security Log Analyzer v1.0")
    print("-" * 40)

    # Step 1: Generate logs
    print("\n[1/4] Generating security logs...")
    log_file = generate_logs(num_entries=50)

    # Step 2: Parse logs
    print("\n[2/4] Parsing log entries...")
    entries = parse_log_file(log_file)
    print(f"  Parsed {len(entries)} entries")

    # Step 3: Flag suspicious entries
    print("\n[3/4] Flagging suspicious entries...")
    suspicious = flag_suspicious(entries)
    print(f"  Flagged {len(suspicious)} suspicious entries")

    # Step 4: AI analysis
    print("\n[4/4] Running AI threat analysis...")
    threats = analyze_threats(suspicious)

    # Generate and save report
    report = generate_report(entries, threats)

    with open("threat_report.json", "w") as f:
        json.dump(report, f, indent=2)

    print_summary(report)
    
    # Secret Mission: Generate firewall rules
    generate_firewall_rules(report)

if __name__ == "__main__":
    main()