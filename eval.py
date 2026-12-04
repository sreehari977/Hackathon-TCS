import time
from explainer import explain

# (log line, correct label)
DATA = [
    ("Dec  4 10:02:11 web01 sshd[3301]: Accepted publickey for deploy from 10.0.0.15 port 52211 ssh2", "likely_normal"),
    ("Dec  4 03:15:02 web01 sshd[2211]: message repeated 48 times: [ Failed password for root from 185.220.101.4 port 51322 ssh2]", "suspicious"),
    ("Dec  4 11:20:09 web01 sshd[4410]: Failed password for jsmith from 10.0.4.22 port 40122 ssh2", "ambiguous"),
    ("EventID=4624 LogonType=2 TargetUserName=asha SourceIp=- WorkstationName=HR-PC-03 Time=10:05", "likely_normal"),
    ("EventID=4625 LogonType=3 TargetUserName=rkumar SourceIp=10.0.4.50 FailureReason=0xC000006A", "ambiguous"),
    ("EventID=1102 The audit log was cleared. SubjectUserName=administrator", "suspicious"),
    ("EventID=4688 NewProcessName=powershell.exe CommandLine=powershell -enc JABzAD0ATgBlAHcA... ParentProcessName=winword.exe", "suspicious"),
    ("EventID=4688 NewProcessName=chrome.exe ParentProcessName=explorer.exe SubjectUserName=asha", "likely_normal"),
    ('192.168.1.20 - - [04/Dec/2026:10:15:32 +0000] "GET /index.html HTTP/1.1" 200 5120', "likely_normal"),
    ('203.0.113.9 - - [04/Dec/2026:10:15:32 +0000] "GET /admin/login.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 512', "suspicious"),
    ('198.51.100.7 - - [04/Dec/2026:09:01:10 +0000] "GET /private/report.pdf HTTP/1.1" 403 220', "ambiguous"),
    ('203.0.113.50 - - [04/Dec/2026:02:44:01 +0000] "GET /../../../../etc/passwd HTTP/1.1" 400 310', "suspicious"),
    ('10.0.2.31 - - [04/Dec/2026:14:20:55 +0000] "POST /login HTTP/1.1" 401 188', "ambiguous"),
    ("EventID=4624 LogonType=10 TargetUserName=admin SourceIp=10.0.1.8 Time=02:30", "ambiguous"),
]

correct = 0
amb_total = 0
amb_hit = 0
misses = []

for i, (line, label) in enumerate(DATA, 1):
    res = explain(line)
    got = res.get("verdict", "error")
    ok = got == label
    correct += ok
    if label == "ambiguous":
        amb_total += 1
        amb_hit += ok
    print(f"{i:2d}. expected={label:14s} got={got:14s} {'OK' if ok else 'MISS'}")
    if not ok:
        misses.append((i, label, got, res.get("plain_english", res.get("error", ""))))
    time.sleep(4)  # avoid free-tier rate limits

print()
print(f"Accuracy: {correct}/{len(DATA)} = {100*correct/len(DATA):.0f}%")
print(f"Ambiguity recall: {amb_hit}/{amb_total}")
print()
for m in misses:
    print("MISS", m)