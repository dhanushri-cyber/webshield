from flask import Flask, request, render_template_string, send_file
import requests
import socket
import json
from bs4 import BeautifulSoup
from urllib.parse import urljoin

app = Flask(__name__)

scan_report = {}

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>WebShield DevSec Audit Console</title>
<style>
body { font-family: Arial; background:#020617; color:#e2e8f0; padding:40px; }
.panel { background:#0f172a; padding:20px; border-radius:10px; margin-top:20px; }
.high { color:#ef4444; }
.medium { color:#f59e0b; }
.low { color:#22c55e; }
button { padding:8px; border:none; border-radius:5px; }
</style>
</head>
<body>

<h1>WebShield DevSec Audit Console</h1>

<form method="POST">
<input name="url" placeholder="https://example.com" size="40" required>
<button>Audit</button>
</form>

{% if issues %}
<div class="panel">
<h3>Security Issues Found: {{count}}</h3>

{% for i in issues %}
<hr>
<p><b>Issue:</b> {{i.issue}}</p>
<p><b>Severity:</b> <span class="{{i.sev}}">{{i.sev}}</span></p>
<p><b>OWASP:</b> {{i.owasp}}</p>
<p><b>Category:</b> {{i.cat}}</p>
<p><b>Fix:</b> {{i.fix}}</p>
{% endfor %}
</div>

<form action="/export">
<button>Download Report</button>
</form>
{% endif %}

</body>
</html>
"""

def add_issue(issues, issue, sev, cat, fix, owasp):
    issues.append({
        "issue": issue,
        "sev": sev,
        "cat": cat,
        "fix": fix,
        "owasp": owasp
    })

def port_open(host, port):
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect((host, port))
        s.close()
        return True
    except:
        return False

def crawl_links(url):
    links = []
    try:
        r = requests.get(url, timeout=5)
        soup = BeautifulSoup(r.text, "html.parser")
        for a in soup.find_all("a", href=True):
            links.append(urljoin(url, a["href"]))
    except:
        pass
    return links[:10]

@app.route("/", methods=["GET","POST"])
def home():
    global scan_report
    issues = []

    if request.method == "POST":
        url = request.form["url"]
        host = url.replace("https://","").replace("http://","").split("/")[0]

        scan_report = {"target": url, "issues": []}

        try:
            r = requests.get(url, timeout=5)
            headers = r.headers

            if not url.startswith("https"):
                add_issue(issues,"HTTPS not enforced","high","Transport",
                          "Redirect HTTP to HTTPS.",
                          "A02: Cryptographic Failures")

            if "Content-Security-Policy" not in headers:
                add_issue(issues,"Missing CSP","high","Browser Security",
                          "Add CSP header.",
                          "A03: Injection")

            cookie = headers.get("Set-Cookie")
            if cookie and "Secure" not in cookie:
                add_issue(issues,"Cookies not Secure","medium","Session",
                          "Set Secure flag.",
                          "A07: Identification & Authentication Failures")

            if headers.get("Server"):
                add_issue(issues,"Server header exposed","medium","Info Disclosure",
                          "Disable server tokens.",
                          "A05: Security Misconfiguration")

            if headers.get("Access-Control-Allow-Origin") == "*":
                add_issue(issues,"CORS wildcard policy","high","Access Control",
                          "Restrict origins.",
                          "A05: Security Misconfiguration")

            if "X-Powered-By" in headers:
                add_issue(issues,"Technology disclosure","low","Info Disclosure",
                          "Remove X-Powered-By.",
                          "A05: Security Misconfiguration")

            for p in [80,443,22]:
                if port_open(host, p):
                    add_issue(issues,f"Port {p} open","low","Attack Surface",
                              "Close unused ports.",
                              "A05: Security Misconfiguration")

            try:
                rob = requests.get(f"https://{host}/robots.txt", timeout=3)
                if rob.status_code == 200:
                    add_issue(issues,"robots.txt exposed","low","Recon",
                              "Review sensitive paths.",
                              "A05: Security Misconfiguration")
            except:
                pass

            try:
                sec = requests.get(f"https://{host}/.well-known/security.txt", timeout=3)
                if sec.status_code != 200:
                    add_issue(issues,"security.txt missing","low","Policy",
                              "Add security.txt file.",
                              "A05: Security Misconfiguration")
            except:
                pass

            links = crawl_links(url)
            if len(links) > 0:
                add_issue(issues,f"Crawler discovered {len(links)} pages","low","Recon",
                          "Review exposed pages.",
                          "A05: Security Misconfiguration")

        except:
            add_issue(issues,"Connection failed","high","Availability",
                      "Check server.",
                      "A09: Security Logging & Monitoring Failures")

        scan_report["issues"] = issues

    return render_template_string(
        HTML,
        issues=issues,
        count=len(issues)
    )

@app.route("/export")
def export():
    with open("report.json","w") as f:
        json.dump(scan_report, f, indent=2)
    return send_file("report.json", as_attachment=True)

if __name__ == "__main__":
    app.run()
