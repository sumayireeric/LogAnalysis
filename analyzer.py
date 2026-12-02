from pathlib import Path

# Settings
MAX_FAILED_ATTEMPTS = 3
SUSPICIOUS_RESOURCES = ("/admin", "/etc/passwd")
LOG_FILE = Path(__file__).parent / "logs.txt"

# Read logs.txt: each line is time,ip,username,event,resource,bytes
log_entries = [
    line.strip().split(",")
    for line in LOG_FILE.read_text().splitlines()
    if line.strip()
]

# Analysis results
failed_attempts_per_ip = {}      # ip -> number of failed logins
suspicious_requests = []         # (ip, resource, time)
suspicious_logins = []           # (ip, username, time)
successful_logins = 0
total_traffic = 0

# Examine every log entry in order
for time, ip, username, event, resource, size in log_entries:
    total_traffic += int(size)

    if event == "login_failed":
        failed_attempts_per_ip[ip] = failed_attempts_per_ip.get(ip, 0) + 1

    elif event == "login_success":
        successful_logins += 1
        # Success after too many failures from the same IP
        if failed_attempts_per_ip.get(ip, 0) > MAX_FAILED_ATTEMPTS:
            suspicious_logins.append((ip, username, time))

    # Requests to sensitive resources
    if event == "http_request" and resource in SUSPICIOUS_RESOURCES:
        suspicious_requests.append((ip, resource, time))

unique_ips = {entry[1] for entry in log_entries}
suspicious_ips = {
    ip for ip, attempts in failed_attempts_per_ip.items()
    if attempts > MAX_FAILED_ATTEMPTS
}


def show_login_analysis():
    print("\n========== LOGIN ANALYSIS ==========")
    for ip, attempts in failed_attempts_per_ip.items():
        level = "CRITICAL" if attempts > MAX_FAILED_ATTEMPTS else "INFO"
        print(f"[{level}] {ip} - {attempts} failed attempts")

    print("\nSuccessful logins following repeated failures:")
    for ip, username, time in suspicious_logins:
        print(f"[CRITICAL] IP: {ip} | User: {username} | Time: {time}")
    if not suspicious_logins:
        print("No suspicious successful logins found.")


def show_web_request_analysis():
    print("\n========== WEB REQUEST ANALYSIS ==========")
    for ip, resource, time in suspicious_requests:
        print(f"[WARNING] IP: {ip} | Resource: {resource} | Time: {time}")
    if not suspicious_requests:
        print("No suspicious web requests detected.")


def show_unique_ips():
    print("\n========== UNIQUE SOURCE IP ADDRESSES ==========")
    for ip in sorted(unique_ips):
        print(ip)
    print(f"\nTotal unique IP addresses: {len(unique_ips)}")


def show_security_report():
    thick_line = "=" * 55
    thin_line = "-" * 55

    # Header
    print(f"\n{thick_line}")
    print("          SOC SECURITY INVESTIGATION REPORT")
    print(thick_line)

    # Statistics
    print(f"Total events analyzed: {len(log_entries)}")
    print(f"Unique source IPs: {len(unique_ips)}")
    print(f"Failed login attempts: {sum(failed_attempts_per_ip.values())}")
    print(f"Successful logins: {successful_logins}")
    print(f"Total traffic analyzed: {total_traffic} bytes")

    # Findings summary
    print(thin_line)
    print("SECURITY FINDINGS")
    print(thin_line)
    print(f"IPs exceeding failed login threshold: {len(suspicious_ips)}")
    print(f"Suspicious web requests: {len(suspicious_requests)}")
    print(f"Successful logins following repeated failures: {len(suspicious_logins)}")

    # Critical findings
    print("\n[CRITICAL FINDINGS]")
    for ip in sorted(suspicious_ips):
        print(f"{ip}: Possible brute-force activity "
              f"({failed_attempts_per_ip[ip]} failed attempts)")
    for ip, username, time in suspicious_logins:
        print(f"{ip}: Successful login after repeated failed attempts.")

    # Warning findings
    print("\n[WARNING FINDINGS]")
    for ip, resource, time in suspicious_requests:
        print(f"{ip}: Accessed {resource}")

    # Recommendations
    print("\n[RECOMMENDED ACTIONS]")
    print("1. Investigate the successful login from 192.168.1.10.")
    print("2. Review requests targeting sensitive web resources.")
    print("3. Correlate suspicious activities with additional logs.")
    print("4. Consider appropriate containment measures after verification.")
    print(f"\n{thick_line}")


# Menu choice -> function
menu_actions = {
    "1": show_login_analysis,
    "2": show_web_request_analysis,
    "3": show_unique_ips,
    "4": show_security_report,
}

while True:
    print("\n")
    print("=" * 45)
    print("         SOC SECURITY LOG ANALYZER")
    print("=" * 45)
    print("1. Analyze login attempts")
    print("2. Investigate suspicious web requests")
    print("3. Display unique IP addresses")
    print("4. Generate security investigation report")
    print("5. Exit")

    choice = input("\nSelect an operation (1-5): ")

    if choice == "5":
        print("\nInvestigation terminated. Goodbye!")
        break
    elif choice in menu_actions:
        menu_actions[choice]()
    else:
        print("\nInvalid selection. Please select 1-5.")