import re
from collections import Counter


LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+) - - '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"\\?(?P<method>\w+) (?P<path>[^\"]+) HTTP/[^"]+" '
    r'(?P<status>\d+) (?P<size>\d+) '
    r'"[^"]*" "(?P<user_agent>[^"]*)"'
)

SQL_KEYWORDS = ["SELECT", "UNION", "DROP", "OR 1=1", "INSERT", "DELETE", "--", ";"]
TRAVERSAL_PATTERNS = ["../", "..\\"]


def parse_log_file(filepath):
    """Parse an Apache Combined Log Format file into structured entries."""
    entries = []
    with open(filepath, "r") as f:
        for line_num, line in enumerate(f, 1):
            match = LOG_PATTERN.match(line.strip())
            if match:
                entry = match.groupdict()
                entry["status"] = int(entry["status"])
                entry["size"] = int(entry["size"])
                entry["line_number"] = line_num
                entry["raw"] = line.strip()
                entries.append(entry)
    return entries


def flag_suspicious(entries):
    """Flag entries as suspicious based on heuristic pattern matching."""
    ip_fail_count = Counter()

    # Count failed logins per IP
    for entry in entries:
        if entry["status"] == 401:
            ip_fail_count[entry["ip"]] += 1

    suspicious = []
    for entry in entries:
        reasons = []
        path_upper = entry["path"].upper()

        # Check for SQL injection patterns
        for keyword in SQL_KEYWORDS:
            if keyword.upper() in path_upper:
                reasons.append(f"SQL keyword detected: {keyword}")
                break

        # Check for directory traversal
        for pattern in TRAVERSAL_PATTERNS:
            if pattern in entry["path"]:
                reasons.append(f"Directory traversal pattern: {pattern}")
                break

        # Check for brute force (IP with >= 5 failed logins)
        if ip_fail_count[entry["ip"]] >= 5 and entry["status"] == 401:
            reasons.append(
                f"Brute force suspect: {ip_fail_count[entry['ip']]} failed logins"
            )

        if reasons:
            entry["suspicious_reasons"] = reasons
            suspicious.append(entry)

    return suspicious


if __name__ == "__main__":
    entries = parse_log_file("access.log")
    suspicious = flag_suspicious(entries)
    print(f"Total entries parsed: {len(entries)}")
    print(f"Suspicious entries flagged: {len(suspicious)}")
    for entry in suspicious[:5]:
        print(f"  [{entry['ip']}] {entry['method']} {entry['path']}")
        print(f"    Reasons: {entry['suspicious_reasons']}")