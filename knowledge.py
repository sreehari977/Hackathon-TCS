import re
import ipaddress

WIN_EVENTS = {
    "4624": "An account successfully logged on.",
    "4625": "An account failed to log on.",
    "4634": "An account was logged off.",
    "4648": "A logon was attempted with explicitly supplied credentials (for example runas).",
    "4672": "Special privileges (admin-level rights) were assigned to a new logon.",
    "4688": "A new process was created.",
    "4697": "A service was installed on the system.",
    "4698": "A scheduled task was created.",
    "4720": "A user account was created.",
    "4722": "A user account was enabled.",
    "4724": "An attempt was made to reset an account's password.",
    "4728": "A member was added to a security-enabled global group.",
    "4732": "A member was added to a security-enabled local group.",
    "4740": "A user account was locked out.",
    "4768": "A Kerberos authentication ticket (TGT) was requested.",
    "4769": "A Kerberos service ticket was requested.",
    "4776": "The computer tried to validate account credentials (NTLM).",
    "1102": "The audit log was cleared.",
    "7045": "A new service was installed (System log).",
}

LOGON_TYPES = {
    "2": "Interactive (someone at the keyboard)",
    "3": "Network (for example a file share)",
    "4": "Batch (scheduled job)",
    "5": "Service (a service starting up)",
    "7": "Unlock (workstation unlocked)",
    "8": "NetworkCleartext (password sent in clear form)",
    "9": "NewCredentials (runas with other credentials)",
    "10": "RemoteInteractive (Remote Desktop)",
    "11": "CachedInteractive (logon using cached credentials)",
}

WIN_STATUS = {
    "0xc000006a": "wrong password",
    "0xc0000064": "user name does not exist",
    "0xc000006d": "logon failure (bad user name or authentication information)",
    "0xc0000234": "account is locked out",
    "0xc0000072": "account is disabled",
    "0xc0000070": "logon attempted outside permitted hours",
}

HTTP_CODES = {
    "200": "OK (request succeeded)", "201": "Created", "204": "No content",
    "301": "Moved permanently (redirect)", "302": "Found (temporary redirect)", "304": "Not modified (cached copy used)",
    "400": "Bad request (server could not understand it)", "401": "Unauthorized (login required or failed)",
    "403": "Forbidden (server refused access)", "404": "Not found", "405": "Method not allowed",
    "408": "Request timeout", "429": "Too many requests (rate limited)",
    "500": "Internal server error", "502": "Bad gateway", "503": "Service unavailable",
}

PORTS = {
    "20": "FTP data", "21": "FTP", "22": "SSH", "23": "Telnet (unencrypted remote login)", "25": "SMTP (mail)",
    "53": "DNS", "80": "HTTP", "110": "POP3 (mail)", "123": "NTP (time)", "135": "Windows RPC", "139": "NetBIOS",
    "143": "IMAP (mail)", "161": "SNMP", "389": "LDAP", "443": "HTTPS", "445": "SMB (Windows file sharing)",
    "465": "SMTPS", "587": "SMTP submission", "993": "IMAPS", "995": "POP3S", "1433": "Microsoft SQL Server",
    "1521": "Oracle database", "3306": "MySQL", "3389": "RDP (Remote Desktop)", "5432": "PostgreSQL",
    "5900": "VNC (remote screen)", "6379": "Redis", "8080": "HTTP alternate", "27017": "MongoDB",
}

DNS_TYPES = {
    "A": "IPv4 address lookup", "AAAA": "IPv6 address lookup", "MX": "mail server lookup",
    "TXT": "free-text record (used for email security, but also abused for data smuggling)",
    "CNAME": "alias lookup", "NS": "name server lookup", "PTR": "reverse lookup (IP to name)",
    "SOA": "zone authority record", "ANY": "request for all record types (often seen in abuse)",
}

CLOUD_EVENTS = {
    "ConsoleLogin": "Someone signed in to the cloud web console.",
    "CreateUser": "A new cloud user was created.",
    "DeleteUser": "A cloud user was deleted.",
    "CreateAccessKey": "A new programmatic access key was created.",
    "AttachUserPolicy": "A permissions policy was attached to a user.",
    "PutUserPolicy": "An inline permissions policy was added to a user.",
    "StopLogging": "Audit logging (CloudTrail) was switched off.",
    "DeleteTrail": "An audit trail was deleted.",
    "PutBucketPolicy": "Access rules on a storage bucket were changed.",
    "DescribeInstances": "A list of virtual machines was requested (read-only).",
    "RunInstances": "New virtual machines were started.",
    "GetObject": "A file was read from storage.",
    "DeleteBucket": "A storage bucket was deleted.",
    "AuthorizeSecurityGroupIngress": "A firewall rule allowing inbound traffic was added.",
    "AssumeRole": "A role (set of permissions) was temporarily taken on.",
}

DOC_RANGES = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
PRIVATE_RANGES = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

SQLI = re.compile(r"(\bor\b\s*1\s*=\s*1|union\s+select|%27|'--|sleep\(|information_schema)", re.I)
TRAVERSAL = re.compile(r"(\.\./|%2e%2e%2f)", re.I)
XSS = re.compile(r"(<script|%3cscript|onerror=)", re.I)
SCANNER = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|hydra)", re.I)
ENC_PS = re.compile(r"powershell.*(-enc\b|-encodedcommand)", re.I)


def detect_type(line):
    low = line.lower()
    if '"eventname"' in low or '"eventsource"' in low:
        return "cloud"
    if re.search(r"event\s*_?id\s*[=:]\s*\d+", low):
        return "windows"
    if re.search(r'"(get|post|put|delete|head|options|patch)\s+\S+\s+http/', low):
        return "web"
    if re.search(r"\b(src|dst)=\d", low) or "proto=" in low:
        return "firewall"
    if re.search(r"\bquery:|\bnamed\[|\bunbound\[", low):
        return "dns"
    if re.search(r"\b(sshd|sudo|cron|useradd|systemd|su)\b", low) or re.match(r"[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d", line):
        return "linux"
    return "other"


def _ip_fact(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    if any(addr in n for n in DOC_RANGES):
        return f"IP {ip} is in a documentation/example range (treat it as an external address in test data)."
    if addr.is_loopback:
        return f"IP {ip} is a loopback address (the machine itself)."
    if any(addr in n for n in PRIVATE_RANGES):
        return f"IP {ip} is a private (internal network) address."
    return f"IP {ip} is a public (internet) address."


def analyse(line):
    ftype = detect_type(line)
    facts = []
    low = line.lower()

    if ftype == "windows":
        m = re.search(r"event\s*_?id\s*[=:]\s*(\d+)", line, re.I)
        if m and m.group(1) in WIN_EVENTS:
            facts.append(f"Windows Event ID {m.group(1)} = {WIN_EVENTS[m.group(1)]}")
        m = re.search(r"logon\s*type\s*[=:]\s*(\d+)", line, re.I)
        if m and m.group(1) in LOGON_TYPES:
            facts.append(f"LogonType {m.group(1)} = {LOGON_TYPES[m.group(1)]}")
        for code in re.findall(r"0x[0-9a-fA-F]{8}", line):
            if code.lower() in WIN_STATUS:
                facts.append(f"Status {code} means: {WIN_STATUS[code.lower()]}")
        if ENC_PS.search(line):
            facts.append("PATTERN HINT: PowerShell started with an encoded command (hides what it runs). A hint, not proof.")

    elif ftype == "web":
        m = re.search(r'"\s(\d{3})\s', line)
        if m and m.group(1) in HTTP_CODES:
            facts.append(f"HTTP status {m.group(1)} = {HTTP_CODES[m.group(1)]}")
        if SQLI.search(line):
            facts.append("PATTERN HINT: the request contains text typical of SQL injection attempts. A hint, not proof.")
        if TRAVERSAL.search(line):
            facts.append("PATTERN HINT: the request contains '../' path traversal text. A hint, not proof.")
        if XSS.search(line):
            facts.append("PATTERN HINT: the request contains script-injection text. A hint, not proof.")
        if SCANNER.search(line):
            facts.append("PATTERN HINT: the user agent names a known scanning/attack tool. A hint, not proof.")

    elif ftype == "firewall":
        m = re.search(r"\b(DROP|ACCEPT|REJECT|DENY|ALLOW)\b", line)
        if m:
            facts.append(f"Firewall action {m.group(1)}: " + ("traffic was blocked by a rule." if m.group(1) in ("DROP", "REJECT", "DENY") else "traffic was allowed."))
        for label, key in (("destination", "DPT"), ("source", "SPT")):
            m = re.search(key + r"=(\d+)", line)
            if m and m.group(1) in PORTS:
                facts.append(f"{label.capitalize()} port {m.group(1)} = {PORTS[m.group(1)]}")

    elif ftype == "linux":
        if "failed password" in low:
            facts.append("'Failed password' in sshd = a password login attempt was rejected.")
        if re.search(r"accepted (publickey|password)", low):
            facts.append("'Accepted publickey/password' in sshd = a login succeeded.")
        if "invalid user" in low:
            facts.append("'Invalid user' in sshd = the login name does not exist on this machine.")
        if re.search(r"sudo:", low):
            facts.append("sudo = a user ran a command with another user's (often root's) privileges.")
        if "useradd" in low:
            facts.append("useradd = a new local user account was created.")
        if "cron" in low:
            facts.append("CRON = the scheduler ran a planned job.")
        if re.search(r"from\s+\S+\s+port\s+\d+", low):
            facts.append("In sshd lines, 'port N' after 'from <IP>' is the client's source port, not the service port (SSH is 22).")
        m = re.search(r"repeated (\d+) times", low)
        if m:
            facts.append(f"The line says the same message repeated {m.group(1)} times.")

    elif ftype == "dns":
        m = re.search(r"query:\s*(\S+)\s+IN\s+(\w+)", line, re.I)
        if m:
            name, rtype = m.group(1), m.group(2).upper()
            if rtype in DNS_TYPES:
                facts.append(f"DNS record type {rtype} = {DNS_TYPES[rtype]}")
            longest = max((len(p) for p in name.split(".")), default=0)
            if longest > 40:
                facts.append(f"PATTERN HINT: one part of the queried name is {longest} characters long, which can indicate data hidden in DNS. A hint, not proof.")

    elif ftype == "cloud":
        m = re.search(r'"eventName"\s*:\s*"(\w+)"', line)
        if m and m.group(1) in CLOUD_EVENTS:
            facts.append(f"Cloud event {m.group(1)} = {CLOUD_EVENTS[m.group(1)]}")
        if '"errorCode"' in line:
            facts.append("The record contains an errorCode, so the action may have failed.")

    seen = set()
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line):
        if ip not in seen:
            seen.add(ip)
            f = _ip_fact(ip)
            if f:
                facts.append(f)

    return ftype, facts