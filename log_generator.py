import random
import datetime


def generate_logs(num_entries=50, output_file="access.log"):
    """Generate realistic Apache Combined Log Format entries with embedded attacks."""
    
    # Normal website paths that regular users would visit
    normal_paths = [
        "/index.html", "/about", "/contact", "/products", "/api/users",
        "/static/style.css", "/images/logo.png", "/blog/post-1", "/faq",
        "/static/app.js"
    ]
    
    # IP addresses representing legitimate visitors
    normal_ips = [
        "192.168.1.100", "10.0.0.45", "172.16.0.88", "192.168.2.201",
        "10.0.1.15", "172.16.1.50", "192.168.3.77", "10.0.2.200"
    ]
    
    # Attacker IPs - each attacker uses a dedicated IP
    attacker_ips = ["203.0.113.42", "198.51.100.77", "45.33.32.156"]
    
    # Mix of browser and script-based user agents
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "curl/7.68.0",
        "python-requests/2.28.0"
    ]
    
    # SQL injection attack paths targeting URL parameters
    sql_injection_paths = [
        "/products?id=1' OR 1=1 --",
        "/api/users?name=admin' UNION SELECT * FROM passwords --",
        "/search?q='; DROP TABLE users; --",
        "/login?user=admin'--&pass=anything",
        "/products?category=1; SELECT * FROM information_schema.tables --"
    ]
    
    # Directory traversal paths attempting to read system files
    traversal_paths = [
        "/static/../../etc/passwd",
        "/images/../../../etc/shadow",
        "/files/....//....//etc/hosts",
        "/download?file=../../config/database.yml",
        "/assets/../../proc/self/environ"
    ]

    base_time = datetime.datetime(2026, 6, 20, 0, 0, 0)
    logs = []
    
    num_attacks = int(num_entries * 0.3)
    num_normal = num_entries - num_attacks
    
    # Generate normal traffic
    for _ in range(num_normal):
        ip = random.choice(normal_ips)
        path = random.choice(normal_paths)
        method = "GET"
        status = random.choice([200, 200, 200, 304, 301])
        size = random.randint(200, 15000)
        agent = random.choice(user_agents[:3])
        timestamp = base_time + datetime.timedelta(
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59)
        )
        logs.append((timestamp, ip, method, path, status, size, agent))
    
    # Generate SQL injection attacks
    sql_count = num_attacks // 3
    for _ in range(sql_count):
        ip = attacker_ips[0]
        path = random.choice(sql_injection_paths)
        method = "GET"
        status = random.choice([200, 500, 403])
        size = random.randint(0, 500)
        agent = random.choice(user_agents[3:])
        timestamp = base_time + datetime.timedelta(
            hours=random.randint(2, 4),
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59)
        )
        logs.append((timestamp, ip, method, path, status, size, agent))
    
    # Generate brute force attacks
    brute_count = num_attacks // 3
    for _ in range(brute_count):
        ip = attacker_ips[1]
        path = "/login"
        method = "POST"
        status = 401
        size = random.randint(100, 300)
        agent = random.choice(user_agents[3:])
        timestamp = base_time + datetime.timedelta(
            hours=random.randint(1, 3),
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59)
        )
        logs.append((timestamp, ip, method, path, status, size, agent))
    
    # Generate directory traversal attacks
    traversal_count = num_attacks - sql_count - brute_count
    for _ in range(traversal_count):
        ip = attacker_ips[2]
        path = random.choice(traversal_paths)
        method = "GET"
        status = random.choice([200, 403, 404])
        size = random.randint(0, 1000)
        agent = random.choice(user_agents[3:])
        timestamp = base_time + datetime.timedelta(
            hours=random.randint(3, 5),
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59)
        )
        logs.append((timestamp, ip, method, path, status, size, agent))
    
    # Sort by timestamp
    logs.sort(key=lambda x: x[0])
    
    # Write to file in Apache Combined Log Format
    with open(output_file, "w") as f:
        for timestamp, ip, method, path, status, size, agent in logs:
            time_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S +0000")
            log_line = (
                f'{ip} - - [{time_str}] '
                f'"{method} {path} HTTP/1.1" {status} {size} '
                f'"-" "{agent}"'
            )
            f.write(log_line + "\n")
    
    print(f"Generated {num_entries} log entries in '{output_file}'")
    print(f"  - Normal traffic: {num_normal}")
    print(f"  - Attack traffic: {num_attacks}")
    return output_file


if __name__ == "__main__":
    generate_logs()