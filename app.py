import os
import re
import requests
import whois
import dns.resolver
import phonenumbers
import json
import io
import socket
import ssl
import subprocess
from flask import Flask, render_template, request, redirect, session, url_for, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from PIL import Image
from PIL.ExifTags import TAGS
from phonenumbers import geocoder, carrier
from reportlab.lib.pagesizes import letter, A4
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from datetime import datetime
from urllib.parse import urlparse

# ============================================================
#  APP SETUP
# ============================================================

app = Flask(__name__)

# SECRET_KEY — set this in Render → Environment Variables
# Generate one at: randomkeygen.com (use 256-bit WEP Key)
_secret = os.environ.get("SECRET_KEY")
if not _secret:
    raise RuntimeError(
        "SECRET_KEY environment variable is not set. "
        "Add it in Render → Environment Variables."
    )
app.secret_key = _secret

# ============================================================
#  DATABASE
# ============================================================

database_url = os.environ.get('DATABASE_URL')
if database_url:
    if database_url.startswith("postgres://"):
        database_url = database_url.replace("postgres://", "postgresql://", 1)
    app.config['SQLALCHEMY_DATABASE_URI'] = database_url
else:
    basedir = os.path.abspath(os.path.dirname(__file__))
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database.db')

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {"pool_pre_ping": True}
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'uploads')

if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

db = SQLAlchemy(app)


# ============================================================
#  MODELS
# ============================================================

class User(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class ScanLog(db.Model):
    id     = db.Column(db.Integer, primary_key=True)
    user   = db.Column(db.String(50))
    target = db.Column(db.String(100))
    module = db.Column(db.String(50))

with app.app_context():
    db.create_all()


# ============================================================
#  HELPERS — API KEY GETTERS
#  All keys come from environment variables only.
#  Set each one in Render → Environment Variables.
# ============================================================

def get_shodan_api_key():
    # Render env var: SHODAN_API_KEY
    # Get a free key at: https://account.shodan.io/
    return os.environ.get('SHODAN_API_KEY', '')

def get_hibp_api_key():
    # Render env var: HIBP_API_KEY
    # Get a key at: https://haveibeenpwned.com/API/Key ($3.50/month)
    return os.environ.get('HIBP_API_KEY', '')

def get_whoisxml_api_key():
    # Render env var: WHOISXML_API_KEY
    # Get a free key at: https://whoisxmlapi.com/ (500 free lookups/month)
    return os.environ.get('WHOISXML_API_KEY', '')

def get_invite_code():
    # Render env var: INVITE_CODE (optional)
    # Set any secret word — users must enter it to register
    # Leave empty to allow open registration
    return os.environ.get('INVITE_CODE', '')

def get_admin_username():
    # Render env var: ADMIN_USERNAME
    # Set this to your username to get admin access
    return os.environ.get('ADMIN_USERNAME', '').strip()


# ============================================================
#  UTILITY
# ============================================================

def clean_domain(domain):
    domain = domain.lower().strip()
    domain = re.sub(r'^https?://', '', domain)
    domain = re.sub(r'^www\.', '', domain)
    domain = domain.split('/')[0].split('?')[0]
    domain = domain.split(':')[0]
    return domain

def save_to_db(module, target):
    db.session.add(ScanLog(user=session['user'], target=target, module=module))
    db.session.commit()

def store_result(result, target):
    session['last_target'] = target
    truncated = []
    for item in result:
        truncated.append({
            'label': str(item.get('label', ''))[:100],
            'data':  str(item.get('data',  ''))[:300],
            'url':   item.get('url', None),
        })
    session['last_res'] = truncated

def is_admin_user(username):
    """
    Returns True if username matches ADMIN_USERNAME env var.
    This is the only admin check — based purely on env var.
    """
    admin = get_admin_username()
    if not admin:
        return False
    return username == admin

def validate_password(password):
    """
    Returns list of error strings. Empty list = password valid.
    Rules: min 6 chars, 1 uppercase, 1 number, 1 special char, no spaces.
    """
    errors = []
    if len(password) < 6:
        errors.append("Password must be at least 6 characters.")
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain at least one number.")
    if not re.search(r'[!@#$%^&*()\-_=+\[\]{};\':",.<>/?`~\\|]', password):
        errors.append("Password must contain at least one special character.")
    if re.search(r'\s', password):
        errors.append("Password must not contain spaces.")
    return errors


# ============================================================
#  OSINT MODULES
# ============================================================

def osint_username(u):
    sites = {
        "Instagram":  f"https://www.instagram.com/{u}/",
        "GitHub":     f"https://github.com/{u}",
        "Telegram":   f"https://t.me/{u}",
        "Reddit":     f"https://www.reddit.com/user/{u}",
        "Twitter/X":  f"https://x.com/{u}",
        "TikTok":     f"https://www.tiktok.com/@{u}",
        "YouTube":    f"https://www.youtube.com/@{u}",
        "Medium":     f"https://medium.com/@{u}",
        "Pinterest":  f"https://www.pinterest.com/{u}",
        "LinkedIn":   f"https://www.linkedin.com/in/{u}"
    }
    results = []
    for platform, url in sites.items():
        try:
            res = requests.get(
                url,
                headers={"User-Agent": "Mozilla/5.0"},
                timeout=5,
                allow_redirects=True
            )
            if res.status_code == 200 and len(res.content) > 1000:
                status = "FOUND"
            else:
                status = "NOT FOUND"
            results.append({"label": platform, "data": status, "url": url if status == "FOUND" else None})
        except Exception:
            results.append({"label": platform, "data": "TIMEOUT", "url": None})
    return results


def osint_email(email):
    domain = email.split('@')[-1].lower()
    results = [
        {"label": "Structure", "data": "Valid Syntax" if "@" in email and "." in domain else "Invalid"}
    ]
    disposable = [
        'yopmail.com', 'tempmail.com', '10minutemail.com',
        'guerrillamail.com', 'mailinator.com', 'temp-mail.org',
        'throwaway.email', 'getnada.com'
    ]
    results.append({"label": "Disposable Check", "data": "HIGH RISK" if domain in disposable else "SAFE"})

    hibp_key = get_hibp_api_key()
    if hibp_key:
        try:
            res = requests.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
                headers={
                    "hibp-api-key": hibp_key,
                    "User-Agent": "NexusRecon-OSINT-Tool"
                },
                timeout=5
            )
            if res.status_code == 200:
                breaches = res.json()
                results.append({"label": "Breach Status", "data": f"PWNED in {len(breaches)} breaches"})
            elif res.status_code == 404:
                results.append({"label": "Breach Status", "data": "Clean — No breaches found"})
            elif res.status_code == 401:
                results.append({"label": "Breach Status", "data": "Invalid HIBP API key"})
            else:
                results.append({"label": "Breach Status", "data": f"API returned {res.status_code}"})
        except Exception:
            results.append({"label": "Breach Check", "data": "Service Offline"})
    else:
        # No API key — show direct links to free breach check sites
        results.append({
            "label": "Breach Check (HIBP)",
            "data":  "Click to check on HaveIBeenPwned",
            "url":   f"https://haveibeenpwned.com/account/{email}"
        })
        results.append({
            "label": "Breach Check (DeHashed)",
            "data":  "Click to check on DeHashed",
            "url":   f"https://dehashed.com/search?query={email}"
        })
        results.append({
            "label": "Breach Check (LeakCheck)",
            "data":  "Click to check on LeakCheck",
            "url":   f"https://leakcheck.io/?query={email}"
        })

    try:
        answers = dns.resolver.resolve(domain, 'MX')
        mx_records = [str(rdata.exchange) for rdata in answers]
        results.append({"label": "Mail Server", "data": mx_records[0] if mx_records else "None"})
    except Exception:
        results.append({"label": "Mail Server", "data": "No MX Record"})

    return results


def osint_ip(ip):
    results = []
    try:
        res = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,city,zip,lat,lon,isp,org,as,mobile,proxy,hosting",
            timeout=5
        ).json()
        if res.get('status') == 'success':
            ip_type = (
                "Mobile"     if res.get('mobile')  else
                "Proxy/VPN"  if res.get('proxy')   else
                "Hosting/DC" if res.get('hosting') else
                "Residential"
            )
            results.extend([
                {"label": "ISP",          "data": res.get('isp', 'Unknown')},
                {"label": "Organization", "data": res.get('org', 'Unknown')},
                {"label": "Location",     "data": f"{res.get('city', 'Unknown')}, {res.get('region', '')}, {res.get('country', 'Unknown')}"},
                {"label": "Coordinates",  "data": f"{res.get('lat')}, {res.get('lon')}"},
                {"label": "ZIP Code",     "data": res.get('zip', 'N/A')},
                {"label": "AS Number",    "data": res.get('as', 'N/A')},
                {"label": "Type",         "data": ip_type},
            ])
        else:
            results.append({"label": "Geolocation", "data": "Lookup Failed"})
    except Exception:
        results.append({"label": "Geolocation", "data": "Lookup Failed"})

    results.append({"label": "Shodan IoT Scan", "data": "View Exposed Ports & Services", "url": f"https://www.shodan.io/host/{ip}"})

    try:
        hostname = socket.gethostbyaddr(ip)[0]
        results.append({"label": "Reverse DNS", "data": hostname})
    except Exception:
        results.append({"label": "Reverse DNS", "data": "No PTR Record"})

    return results


def osint_phone(n):
    """
    Accepts numbers in these formats:
    - With country code:    +91 9876543210  /  +1 2025551234
    - With country prefix:  0091 9876543210
    - Just digits (tries IN first, then US):  9876543210
    The country_code param from the form overrides auto-detection.
    """
    # Strip all spaces, dashes, brackets for cleaner parsing
    n = re.sub(r'[\s\-().]+', '', n.strip())

    # If no + prefix, try adding it
    if not n.startswith('+'):
        # If starts with 00, replace with +
        if n.startswith('00'):
            n = '+' + n[2:]

    parsed = None
    # Try parsing as-is first (works for +XX numbers)
    try:
        parsed = phonenumbers.parse(n, None)
    except Exception:
        pass

    # If failed, try common default regions
    if parsed is None or not phonenumbers.is_valid_number(parsed):
        for region in ['IN', 'US', 'GB', 'AE', 'PK', 'BD']:
            try:
                candidate = phonenumbers.parse(n, region)
                if phonenumbers.is_valid_number(candidate):
                    parsed = candidate
                    break
            except Exception:
                continue

    if parsed is None or not phonenumbers.is_valid_number(parsed):
        return [{"label": "Status", "data": "Invalid Number — try adding country code e.g. +91XXXXXXXXXX"}]

    number_type = phonenumbers.number_type(parsed)
    type_str = (
        "Mobile"     if number_type == phonenumbers.PhoneNumberType.MOBILE     else
        "Fixed Line" if number_type == phonenumbers.PhoneNumberType.FIXED_LINE else
        "Other"
    )

    intl_format = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    e164_format = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)

    # Clean number for URLs — digits and + only
    url_number = e164_format.replace('+', '')
    e164_encoded = e164_format.replace('+', '%2B')

    results = [
        {"label": "Valid",                "data": "Yes"},
        {"label": "Country",              "data": phonenumbers.region_code_for_number(parsed)},
        {"label": "Location",             "data": geocoder.description_for_number(parsed, "en") or "Unknown"},
        {"label": "Carrier",              "data": carrier.name_for_number(parsed, "en") or "Unknown"},
        {"label": "Type",                 "data": type_str},
        {"label": "International Format", "data": intl_format},
        {"label": "E164 Format",          "data": e164_format},
    ]

    # ── OWNER LOOKUP LINKS ──
    # Truecaller — best for getting registered name
    results.append({
        "label": "Truecaller Lookup",
        "data":  "Search owner name on Truecaller",
        "url":   f"https://www.truecaller.com/search/in/{url_number}"
    })

    # WhatsApp — check if number is on WhatsApp
    results.append({
        "label": "WhatsApp Check",
        "data":  "Open chat on WhatsApp",
        "url":   f"https://wa.me/{url_number}"
    })

    # Telegram — check if number is on Telegram
    results.append({
        "label": "Telegram Check",
        "data":  "Search on Telegram",
        "url":   f"https://t.me/+{url_number}"
    })

    # Sync.me — another name lookup directory
    results.append({
        "label": "Sync.me Lookup",
        "data":  "Search owner name on Sync.me",
        "url":   f"https://sync.me/search/?number={e164_encoded}"
    })

    # NumLookup — free reverse phone lookup
    results.append({
        "label": "NumLookup",
        "data":  "Free reverse phone lookup",
        "url":   f"https://www.numlookup.com/?number={e164_encoded}"
    })

    return results


def osint_whois(domain):
    clean = clean_domain(domain)
    results = []

    try:
        w = whois.whois(clean)
        if w.domain_name:
            domain_name = w.domain_name[0] if isinstance(w.domain_name, list) else w.domain_name
            results.append({"label": "Domain Name", "data": str(domain_name)})
        if w.registrar:
            results.append({"label": "Registrar", "data": str(w.registrar)})
        if w.creation_date:
            creation = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            results.append({"label": "Created", "data": str(creation)})
        if w.expiration_date:
            expiry = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
            results.append({"label": "Expires", "data": str(expiry)})
        if w.updated_date:
            updated = w.updated_date[0] if isinstance(w.updated_date, list) else w.updated_date
            results.append({"label": "Updated", "data": str(updated)})
        if w.name_servers:
            ns_list = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers]
            results.append({"label": "Name Servers", "data": ", ".join(str(ns) for ns in ns_list[:3])})
        if w.status:
            status = w.status if isinstance(w.status, list) else [w.status]
            results.append({"label": "Status", "data": status[0] if status else "Unknown"})
        if w.emails:
            emails = w.emails if isinstance(w.emails, list) else [w.emails]
            results.append({"label": "Contact", "data": ", ".join(emails[:2])})
        if w.org:
            results.append({"label": "Organization", "data": str(w.org)})
        if results:
            return results
    except Exception as e:
        print(f"Python-whois failed: {e}")

    try:
        result = subprocess.run(
            ['whois', clean],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0 and result.stdout:
            whois_text = result.stdout
            patterns = {
                "Domain Name":   r"Domain Name:\s*(.+)",
                "Registrar":     r"Registrar:\s*(.+)",
                "Creation Date": r"Creation Date:\s*(.+)",
                "Expiry Date":   r"Registry Expiry Date:\s*(.+)",
                "Updated Date":  r"Updated Date:\s*(.+)",
                "Status":        r"Domain Status:\s*(.+)",
                "Name Server":   r"Name Server:\s*(.+)"
            }
            for label, pattern in patterns.items():
                matches = re.findall(pattern, whois_text, re.IGNORECASE)
                if matches:
                    if label == "Name Server" and len(matches) > 1:
                        results.append({"label": label, "data": ", ".join(matches[:3])})
                    else:
                        results.append({"label": label, "data": matches[0].strip()})
            if results:
                return results
    except subprocess.TimeoutExpired:
        print("System whois timeout")
    except FileNotFoundError:
        print("System whois command not found")
    except Exception as e:
        print(f"System whois failed: {e}")

    whoisxml_key = get_whoisxml_api_key()
    if whoisxml_key:
        try:
            api_url = f"https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey={whoisxml_key}&domainName={clean}&outputFormat=json"
            res = requests.get(api_url, timeout=10)
            if res.status_code == 200:
                data = res.json()
                if 'WhoisRecord' in data:
                    record = data['WhoisRecord']
                    if 'registryData' in record:
                        reg = record['registryData']
                        results.append({"label": "Domain",    "data": record.get('domainName', clean)})
                        results.append({"label": "Registrar", "data": reg.get('registrarName', 'Unknown')})
                        results.append({"label": "Created",   "data": reg.get('createdDate', 'N/A')})
                        results.append({"label": "Expires",   "data": reg.get('expiresDate', 'N/A')})
                        if results:
                            return results
        except Exception as e:
            print(f"WhoisXML API failed: {e}")

    if not results:
        return [
            {"label": "WHOIS Status",    "data": "Unable to retrieve WHOIS data"},
            {"label": "Possible Reason", "data": "Domain privacy, invalid domain, or rate limiting"},
            {"label": "Manual Lookup",   "data": f"Try whois.domaintools.com/{clean}", "url": f"https://whois.domaintools.com/{clean}"},
        ]
    return results


def osint_dns(domain):
    clean = clean_domain(domain)
    results = []
    record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'CAA']

    for r_type in record_types:
        try:
            answers = dns.resolver.resolve(clean, r_type)
            for rdata in answers:
                results.append({"label": f"DNS ({r_type})", "data": str(rdata)})
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            results.append({"label": "DNS Error", "data": "Domain does not exist"})
            break
        except Exception:
            continue

    try:
        dns.resolver.resolve(clean, 'DNSKEY')
        results.append({"label": "DNSSEC", "data": "Enabled ✓"})
    except Exception:
        results.append({"label": "DNSSEC", "data": "Not Enabled"})

    return results if results else [{"label": "DNS", "data": "No Public Records Found"}]


def osint_dork(target):
    clean = clean_domain(target)
    return [
        {"label": "Cloud Leaks",  "data": "AWS S3 Buckets",     "url": f"https://www.google.com/search?q=site:s3.amazonaws.com+%22{clean}%22"},
        {"label": "Admin Panels", "data": "Login Portals",       "url": f"https://www.google.com/search?q=site:{clean}+inurl:admin+OR+inurl:login"},
        {"label": "Directories",  "data": "Open Directories",    "url": f"https://www.google.com/search?q=site:{clean}+intitle:index.of"},
        {"label": "Files",        "data": "Exposed Documents",   "url": f"https://www.google.com/search?q=site:{clean}+ext:pdf+OR+ext:doc+OR+ext:xls"},
        {"label": "Config Files", "data": "Configuration Leaks", "url": f"https://www.google.com/search?q=site:{clean}+ext:env+OR+ext:config+OR+ext:conf"},
        {"label": "Subdomains",   "data": "Find Subdomains",     "url": f"https://www.google.com/search?q=site:*.{clean}"},
        {"label": "GitHub",       "data": "Code Repositories",   "url": f"https://github.com/search?q={clean}&type=code"},
    ]


def osint_ssl(domain):
    clean = clean_domain(domain)
    results = []
    try:
        context = ssl.create_default_context()
        with socket.create_connection((clean, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=clean) as ssock:
                cert = ssock.getpeercert()
                results.append({"label": "Subject",       "data": dict(x[0] for x in cert['subject'])['commonName']})
                results.append({"label": "Issuer",        "data": dict(x[0] for x in cert['issuer'])['commonName']})
                results.append({"label": "Valid From",    "data": cert['notBefore']})
                results.append({"label": "Valid Until",   "data": cert['notAfter']})
                results.append({"label": "Version",       "data": str(cert['version'])})
                results.append({"label": "Serial Number", "data": cert['serialNumber']})
                if 'subjectAltName' in cert:
                    sans = [x[1] for x in cert['subjectAltName']]
                    results.append({"label": "Alt Names", "data": ", ".join(sans[:5])})
    except Exception as e:
        results.append({"label": "SSL Error", "data": f"Unable to retrieve certificate: {str(e)}"})
    return results


def osint_headers(url):
    if not url.startswith('http'):
        url = f"https://{url}"
    results = []
    try:
        res = requests.get(url, timeout=10, allow_redirects=True)
        headers = res.headers
        security_headers = {
            'Strict-Transport-Security': 'HSTS',
            'Content-Security-Policy':   'CSP',
            'X-Frame-Options':           'Clickjacking Protection',
            'X-Content-Type-Options':    'MIME Sniffing Protection',
            'X-XSS-Protection':          'XSS Protection',
            'Referrer-Policy':           'Referrer Policy',
            'Permissions-Policy':        'Permissions Policy',
        }
        for header, desc in security_headers.items():
            if header in headers:
                results.append({"label": f"{desc} ✓", "data": headers[header][:100]})
            else:
                results.append({"label": f"{desc} ✗", "data": "Not Set (Vulnerable)"})
        if 'Server' in headers:
            results.append({"label": "Server",     "data": headers['Server']})
        if 'X-Powered-By' in headers:
            results.append({"label": "Technology", "data": headers['X-Powered-By']})
        results.append({"label": "Status Code", "data": str(res.status_code)})
        results.append({"label": "Final URL",   "data": res.url})
    except Exception as e:
        results.append({"label": "Error", "data": f"Unable to fetch headers: {str(e)}"})
    return results


def osint_subdomain(domain):
    clean = clean_domain(domain)
    results = []
    subdomains = set()

    common_subs = [
        'www', 'mail', 'ftp', 'smtp', 'pop', 'ns1', 'ns2', 'admin',
        'blog', 'dev', 'staging', 'test', 'api', 'portal', 'shop',
        'store', 'mobile', 'app', 'vpn', 'remote', 'cdn', 'assets',
        'static', 'secure'
    ]
    for sub in common_subs:
        try:
            full_domain = f"{sub}.{clean}"
            answers = dns.resolver.resolve(full_domain, 'A')
            if answers:
                ip = str(answers[0])
                subdomains.add(f"{full_domain} → {ip}")
        except Exception:
            continue

    try:
        res = requests.get(f"https://crt.sh/?q=%.{clean}&output=json", timeout=10)
        if res.status_code == 200:
            data = res.json()
            for entry in data[:20]:
                name = entry.get('name_value', '').strip()
                if name and not name.startswith('*'):
                    subdomains.add(name)
    except Exception:
        pass

    if subdomains:
        for sub in sorted(list(subdomains)[:15]):
            results.append({"label": "Subdomain", "data": sub})
    else:
        results.append({"label": "Subdomains", "data": "No subdomains discovered"})

    return results


def osint_shodan(ip):
    api_key = get_shodan_api_key()
    if not api_key:
        return [
            {"label": "Shodan",        "data": "API Key Not Configured (set SHODAN_API_KEY in Render)"},
            {"label": "Manual Lookup", "data": "View on Shodan", "url": f"https://www.shodan.io/host/{ip}"},
        ]
    results = []
    try:
        res = requests.get(f"https://api.shodan.io/shodan/host/{ip}?key={api_key}", timeout=10)
        if res.status_code == 200:
            data = res.json()
            results.append({"label": "IP",              "data": data.get('ip_str', ip)})
            results.append({"label": "Organization",    "data": data.get('org', 'Unknown')})
            results.append({"label": "OS",              "data": data.get('os', 'Unknown')})
            results.append({"label": "Open Ports",      "data": ", ".join(map(str, data.get('ports', [])))})
            results.append({"label": "Hostnames",       "data": ", ".join(data.get('hostnames', ['None']))})
            vulns = data.get('vulns', [])
            results.append({"label": "Vulnerabilities", "data": f"{len(vulns)} CVEs Found" if vulns else "None Detected"})
            for service in data.get('data', [])[:3]:
                port    = service.get('port', 'Unknown')
                product = service.get('product', service.get('_shodan', {}).get('module', 'Unknown'))
                results.append({"label": f"Port {port}", "data": product})
        elif res.status_code == 401:
            results.append({"label": "Shodan Error", "data": "Invalid API key"})
        elif res.status_code == 404:
            results.append({"label": "Shodan",       "data": "No data found for this IP"})
        else:
            results.append({"label": "Shodan Error", "data": f"API returned status {res.status_code}"})
    except Exception as e:
        results.append({"label": "Shodan Error", "data": str(e)})
    return results


def extract_meta(path):
    results = []
    try:
        img = Image.open(path)
        results.append({"label": "Format", "data": str(img.format)})
        results.append({"label": "Size",   "data": f"{img.size[0]}x{img.size[1]}"})
        results.append({"label": "Mode",   "data": str(img.mode)})
        exif = img._getexif()
        if exif:
            for tag, val in exif.items():
                tag_name = TAGS.get(tag, tag)
                if isinstance(val, bytes):
                    continue
                results.append({"label": str(tag_name), "data": str(val)[:200]})
        else:
            results.append({"label": "EXIF", "data": "No metadata found (may be stripped)"})
    except Exception as e:
        results.append({"label": "Error", "data": f"Failed to process: {str(e)}"})
    finally:
        try:
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass
    return results


# ============================================================
#  ROUTES
# ============================================================

@app.route('/')
def index():
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        uname = request.form.get('username', '').strip()
        pword = request.form.get('password', '')
        user  = User.query.filter_by(username=uname).first()
        if user and check_password_hash(user.password, pword):
            session['user'] = uname
            session.permanent = True
            return redirect(url_for('dashboard'))
        else:
            error = "Invalid username or password."
    return render_template('login.html', error=error)


@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    invite_code = get_invite_code()

    if request.method == 'POST':
        uname        = request.form.get('username', '').strip()
        pword        = request.form.get('password', '')
        entered_code = request.form.get('invite_code', '').strip()

        if invite_code and entered_code != invite_code:
            error = "Invalid invite code."
        elif not uname or not pword:
            error = "Username and password are required."
        elif len(uname) < 3:
            error = "Username must be at least 3 characters."
        elif User.query.filter_by(username=uname).first():
            error = "Username already taken."
        else:
            pw_errors = validate_password(pword)
            if pw_errors:
                error = pw_errors[0]
            else:
                db.session.add(User(
                    username=uname,
                    password=generate_password_hash(pword, method='scrypt')
                ))
                db.session.commit()
                return redirect(url_for('login'))

    return render_template('register.html', error=error, invite_required=bool(invite_code))


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))

    result      = []
    target_name = ""
    history     = ScanLog.query.filter_by(user=session['user']).order_by(ScanLog.id.desc()).limit(5).all()

    if request.method == 'POST':
        module      = request.form.get('module', '')
        target_name = request.form.get('target', '').strip()

        if module == "metadata":
            file = request.files.get('metadata_file')
            if file and file.filename:
                target_name = secure_filename(file.filename)
                path = os.path.join(app.config['UPLOAD_FOLDER'], target_name)
                file.save(path)
                result = extract_meta(path)
                save_to_db(module, target_name)
                store_result(result, target_name)

        elif target_name:
            module_map = {
                "username":  osint_username,
                "email":     osint_email,
                "ip":        osint_ip,
                "phone":     osint_phone,
                "whois":     osint_whois,
                "dns":       osint_dns,
                "dork":      osint_dork,
                "ssl":       osint_ssl,
                "headers":   osint_headers,
                "subdomain": osint_subdomain,
                "shodan":    osint_shodan,
            }
            fn = module_map.get(module)
            if fn:
                result = fn(target_name)
                save_to_db(module, target_name)
                store_result(result, target_name)

        history = ScanLog.query.filter_by(user=session['user']).order_by(ScanLog.id.desc()).limit(5).all()

    is_admin = is_admin_user(session['user'])
    return render_template('dashboard.html', result=result, target_name=target_name, history=history, is_admin=is_admin)


@app.route('/export/<fmt>')
def export(fmt):
    if 'user' not in session:
        return redirect(url_for('login'))

    res       = session.get('last_res', [])
    target    = session.get('last_target', 'nexus_report')
    operator  = session.get('user', 'Unknown')
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    date_only = datetime.now().strftime("%B %d, %Y")
    time_only = datetime.now().strftime("%H:%M:%S UTC")
    file_ts   = datetime.now().strftime('%Y%m%d_%H%M%S')

    # ── JSON EXPORT ──────────────────────────────────────────────
    if fmt == 'json':
        export_data = {
            "report": {
                "title":        "NexusRecon Intelligence Report",
                "version":      "3.0",
                "generated_by": "NexusRecon OSINT Platform",
                "generated_at": timestamp,
                "classification": "CONFIDENTIAL"
            },
            "target": {
                "identifier": target,
                "scan_date":  date_only,
                "scan_time":  time_only,
                "operator":   operator
            },
            "findings": [
                {
                    "index":  i + 1,
                    "label":  item.get('label', ''),
                    "data":   item.get('data', ''),
                    "source": item.get('url', None)
                }
                for i, item in enumerate(res)
            ],
            "summary": {
                "total_findings": len(res),
                "findings_with_sources": sum(1 for item in res if item.get('url'))
            }
        }
        return send_file(
            io.BytesIO(json.dumps(export_data, indent=4).encode()),
            mimetype='application/json',
            as_attachment=True,
            download_name=f"NexusRecon_{target}_{file_ts}.json"
        )

    # ── PDF EXPORT ───────────────────────────────────────────────
    buffer = io.BytesIO()

    # Colors
    COL_BLACK      = colors.HexColor('#0A0A0A')
    COL_DARK       = colors.HexColor('#1a1f2e')
    COL_ACCENT     = colors.HexColor('#1B4F8A')
    COL_ACCENT2    = colors.HexColor('#0d2d52')
    COL_BLUE_LIGHT = colors.HexColor('#E8F0FB')
    COL_ROW_ALT    = colors.HexColor('#F5F7FA')
    COL_WHITE      = colors.white
    COL_BORDER     = colors.HexColor('#C5CFE0')
    COL_MUTED      = colors.HexColor('#6B7280')
    COL_GOLD       = colors.HexColor('#B8860B')
    COL_GREEN      = colors.HexColor('#166534')
    COL_GREEN_BG   = colors.HexColor('#DCFCE7')

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=20*mm,
        leftMargin=20*mm,
        topMargin=15*mm,
        bottomMargin=20*mm,
        title=f"NexusRecon Report — {target}",
        author="NexusRecon OSINT Platform",
        subject="Intelligence Report",
    )

    w, h = A4
    styles = getSampleStyleSheet()
    story  = []

    # ── Styles ──
    style_title = ParagraphStyle(
        'ReportTitle',
        fontName='Helvetica-Bold',
        fontSize=22,
        textColor=COL_WHITE,
        leading=28,
        spaceAfter=2,
    )
    style_sub = ParagraphStyle(
        'ReportSub',
        fontName='Helvetica',
        fontSize=9,
        textColor=colors.HexColor('#A0B4CC'),
        leading=13,
    )
    style_section = ParagraphStyle(
        'SectionHead',
        fontName='Helvetica-Bold',
        fontSize=10,
        textColor=COL_ACCENT,
        leading=14,
        spaceBefore=14,
        spaceAfter=6,
        borderPad=4,
    )
    style_label = ParagraphStyle(
        'Label',
        fontName='Helvetica-Bold',
        fontSize=8.5,
        textColor=COL_ACCENT,
        leading=12,
    )
    style_value = ParagraphStyle(
        'Value',
        fontName='Helvetica',
        fontSize=9,
        textColor=COL_BLACK,
        leading=13,
        wordWrap='CJK',
    )
    style_url = ParagraphStyle(
        'URL',
        fontName='Helvetica-Oblique',
        fontSize=7.5,
        textColor=COL_ACCENT,
        leading=11,
        wordWrap='CJK',
    )
    style_footer = ParagraphStyle(
        'Footer',
        fontName='Helvetica-Oblique',
        fontSize=7,
        textColor=COL_MUTED,
        leading=10,
        alignment=TA_CENTER,
    )
    style_meta_label = ParagraphStyle(
        'MetaLabel',
        fontName='Helvetica-Bold',
        fontSize=8,
        textColor=COL_MUTED,
        leading=11,
    )
    style_meta_value = ParagraphStyle(
        'MetaValue',
        fontName='Helvetica',
        fontSize=9,
        textColor=COL_BLACK,
        leading=12,
    )

    # ── HEADER BANNER ──
    def draw_header(canvas_obj, doc_obj):
        canvas_obj.saveState()
        # Dark header background
        canvas_obj.setFillColor(COL_DARK)
        canvas_obj.rect(0, h - 68*mm, w, 68*mm, fill=1, stroke=0)
        # Accent stripe at very top
        canvas_obj.setFillColor(COL_ACCENT)
        canvas_obj.rect(0, h - 3*mm, w, 3*mm, fill=1, stroke=0)
        # Left accent bar
        canvas_obj.setFillColor(COL_ACCENT)
        canvas_obj.rect(20*mm, h - 58*mm, 1.5*mm, 46*mm, fill=1, stroke=0)
        # Title
        canvas_obj.setFillColor(COL_WHITE)
        canvas_obj.setFont('Helvetica-Bold', 22)
        canvas_obj.drawString(26*mm, h - 22*mm, 'NEXUSRECON')
        canvas_obj.setFont('Helvetica', 11)
        canvas_obj.setFillColor(colors.HexColor('#A0B4CC'))
        canvas_obj.drawString(26*mm, h - 30*mm, 'Intelligence Report')
        # Divider line
        canvas_obj.setStrokeColor(COL_ACCENT)
        canvas_obj.setLineWidth(0.5)
        canvas_obj.line(26*mm, h - 34*mm, w - 20*mm, h - 34*mm)
        # Meta info in header
        canvas_obj.setFont('Helvetica-Bold', 7.5)
        canvas_obj.setFillColor(colors.HexColor('#7A9BBF'))
        canvas_obj.drawString(26*mm, h - 41*mm, 'TARGET')
        canvas_obj.drawString(90*mm, h - 41*mm, 'OPERATOR')
        canvas_obj.drawString(145*mm, h - 41*mm, 'DATE')
        canvas_obj.setFont('Helvetica', 9)
        canvas_obj.setFillColor(COL_WHITE)
        canvas_obj.drawString(26*mm, h - 48*mm, str(target)[:35])
        canvas_obj.drawString(90*mm, h - 48*mm, str(operator))
        canvas_obj.drawString(145*mm, h - 48*mm, date_only)
        canvas_obj.setFont('Helvetica', 8)
        canvas_obj.setFillColor(colors.HexColor('#A0B4CC'))
        canvas_obj.drawString(145*mm, h - 54*mm, time_only)
        # CONFIDENTIAL badge
        canvas_obj.setFillColor(COL_ACCENT)
        canvas_obj.roundRect(w - 50*mm, h - 50*mm, 28*mm, 9*mm, 2*mm, fill=1, stroke=0)
        canvas_obj.setFont('Helvetica-Bold', 7)
        canvas_obj.setFillColor(COL_WHITE)
        canvas_obj.drawCentredString(w - 36*mm, h - 45.5*mm, 'CONFIDENTIAL')
        # Footer line
        canvas_obj.setStrokeColor(COL_BORDER)
        canvas_obj.setLineWidth(0.3)
        canvas_obj.line(20*mm, 14*mm, w - 20*mm, 14*mm)
        # Footer text
        canvas_obj.setFont('Helvetica-Oblique', 7)
        canvas_obj.setFillColor(COL_MUTED)
        canvas_obj.drawString(20*mm, 9*mm, f'Generated by NexusRecon v3  |  {timestamp}  |  Operator: {operator}')
        canvas_obj.drawRightString(w - 20*mm, 9*mm, f'Page {doc_obj.page}')
        canvas_obj.restoreState()

    def draw_later_pages(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setFillColor(COL_ACCENT)
        canvas_obj.rect(0, h - 3*mm, w, 3*mm, fill=1, stroke=0)
        canvas_obj.setFont('Helvetica-Bold', 8)
        canvas_obj.setFillColor(COL_ACCENT)
        canvas_obj.drawString(20*mm, h - 10*mm, 'NEXUSRECON')
        canvas_obj.setFont('Helvetica', 8)
        canvas_obj.setFillColor(COL_MUTED)
        canvas_obj.drawString(45*mm, h - 10*mm, f'— Intelligence Report — {target}')
        canvas_obj.setStrokeColor(COL_BORDER)
        canvas_obj.setLineWidth(0.3)
        canvas_obj.line(20*mm, h - 13*mm, w - 20*mm, h - 13*mm)
        canvas_obj.line(20*mm, 14*mm, w - 20*mm, 14*mm)
        canvas_obj.setFont('Helvetica-Oblique', 7)
        canvas_obj.setFillColor(COL_MUTED)
        canvas_obj.drawString(20*mm, 9*mm, f'Generated by NexusRecon v3  |  {timestamp}  |  Operator: {operator}')
        canvas_obj.drawRightString(w - 20*mm, 9*mm, f'Page {doc_obj.page}')
        canvas_obj.restoreState()

    # Spacer for header height on first page
    story.append(Spacer(1, 62*mm))

    # ── SUMMARY BOX ──
    story.append(Paragraph('SCAN SUMMARY', style_section))
    findings_with_src = sum(1 for item in res if item.get('url'))
    summary_data = [
        [
            Paragraph('TOTAL FINDINGS', style_meta_label),
            Paragraph('SOURCES FOUND', style_meta_label),
            Paragraph('SCAN MODULE', style_meta_label),
            Paragraph('CLASSIFICATION', style_meta_label),
        ],
        [
            Paragraph(str(len(res)), ParagraphStyle('Big', fontName='Helvetica-Bold', fontSize=18, textColor=COL_ACCENT, leading=22)),
            Paragraph(str(findings_with_src), ParagraphStyle('Big2', fontName='Helvetica-Bold', fontSize=18, textColor=COL_GREEN, leading=22)),
            Paragraph(target[:20], ParagraphStyle('Mod', fontName='Helvetica-Bold', fontSize=11, textColor=COL_BLACK, leading=14)),
            Paragraph('CONFIDENTIAL', ParagraphStyle('Class', fontName='Helvetica-Bold', fontSize=9, textColor=COL_ACCENT, leading=12)),
        ]
    ]
    summary_table = Table(summary_data, colWidths=[40*mm, 40*mm, 60*mm, 40*mm])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND',  (0,0), (-1,0), COL_BLUE_LIGHT),
        ('BACKGROUND',  (0,1), (-1,1), COL_WHITE),
        ('BOX',         (0,0), (-1,-1), 0.5, COL_BORDER),
        ('INNERGRID',   (0,0), (-1,-1), 0.3, COL_BORDER),
        ('TOPPADDING',  (0,0), (-1,-1), 6),
        ('BOTTOMPADDING',(0,0),(-1,-1), 6),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING',(0,0), (-1,-1), 8),
        ('VALIGN',      (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 6*mm))

    # ── FINDINGS TABLE ──
    story.append(Paragraph('INTELLIGENCE FINDINGS', style_section))
    story.append(HRFlowable(width='100%', thickness=0.5, color=COL_BORDER, spaceAfter=4))

    # Table header
    findings_data = [[
        Paragraph('#', ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8, textColor=COL_WHITE, leading=11)),
        Paragraph('FIELD', ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8, textColor=COL_WHITE, leading=11)),
        Paragraph('FINDING / VALUE', ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8, textColor=COL_WHITE, leading=11)),
    ]]

    for i, item in enumerate(res):
        label = str(item.get('label', '')).upper()
        data  = str(item.get('data',  ''))
        url   = item.get('url', None)

        # Value cell: data + optional URL
        if url:
            value_content = Paragraph(
                f'{data}<br/><font color="#1B4F8A" size="7.5"><i>{str(url)[:80]}</i></font>',
                style_value
            )
        else:
            value_content = Paragraph(data, style_value)

        row_bg = COL_WHITE if i % 2 == 0 else COL_ROW_ALT

        findings_data.append([
            Paragraph(str(i+1), ParagraphStyle('Num', fontName='Helvetica', fontSize=8, textColor=COL_MUTED, leading=11, alignment=TA_CENTER)),
            Paragraph(label, style_label),
            value_content,
        ])

    findings_table = Table(findings_data, colWidths=[10*mm, 50*mm, 110*mm], repeatRows=1)

    # Build alternating row styles
    table_styles = [
        # Header row
        ('BACKGROUND',   (0,0), (-1,0), COL_ACCENT2),
        ('ROWBACKGROUNDS',(0,1),(-1,-1), [COL_WHITE, COL_ROW_ALT]),
        ('BOX',          (0,0), (-1,-1), 0.5, COL_BORDER),
        ('INNERGRID',    (0,0), (-1,-1), 0.3, COL_BORDER),
        ('TOPPADDING',   (0,0), (-1,-1), 5),
        ('BOTTOMPADDING',(0,0), (-1,-1), 5),
        ('LEFTPADDING',  (0,0), (-1,-1), 6),
        ('RIGHTPADDING', (0,0), (-1,-1), 6),
        ('VALIGN',       (0,0), (-1,-1), 'TOP'),
        ('ALIGN',        (0,0), (0,-1),  'CENTER'),
        # Left accent border on label column
        ('LINEAFTER',    (1,1), (1,-1),  0.5, COL_BORDER),
    ]
    findings_table.setStyle(TableStyle(table_styles))
    story.append(findings_table)

    # ── FOOTER NOTE ──
    story.append(Spacer(1, 8*mm))
    story.append(HRFlowable(width='100%', thickness=0.3, color=COL_BORDER))
    story.append(Spacer(1, 3*mm))
    story.append(Paragraph(
        'This report is generated automatically by NexusRecon OSINT Platform. '
        'All information is collected from publicly available sources. '
        'For authorized use only. Do not distribute without permission.',
        style_footer
    ))

    doc.build(story, onFirstPage=draw_header, onLaterPages=draw_later_pages)
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f"NexusRecon_{target}_{file_ts}.pdf"
    )


# ============================================================
#  ADMIN ROUTES
#  Access controlled by ADMIN_USERNAME environment variable.
#  Set ADMIN_USERNAME in Render → Environment Variables.
# ============================================================

@app.route('/admin')
def admin():
    if 'user' not in session:
        return redirect(url_for('login'))
    if not is_admin_user(session['user']):
        return redirect(url_for('dashboard'))

    users = db.session.query(
        User.id,
        User.username,
        db.func.count(ScanLog.id).label('scan_count')
    ).outerjoin(ScanLog, User.username == ScanLog.user)\
     .group_by(User.id, User.username)\
     .order_by(User.id).all()

    logs         = ScanLog.query.order_by(ScanLog.id.desc()).limit(200).all()
    total_users  = User.query.count()
    total_scans  = ScanLog.query.count()
    module_stats = db.session.query(
        ScanLog.module,
        db.func.count(ScanLog.id).label('cnt')
    ).group_by(ScanLog.module).order_by(db.func.count(ScanLog.id).desc()).all()

    return render_template('admin.html',
        users=users,
        logs=logs,
        total_users=total_users,
        total_scans=total_scans,
        module_stats=module_stats,
        admin_username=get_admin_username()
    )


@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    if 'user' not in session:
        return redirect(url_for('login'))
    if not is_admin_user(session['user']):
        return redirect(url_for('dashboard'))
    user_to_delete = User.query.get(user_id)
    if user_to_delete:
        # Never allow deleting the admin account
        if is_admin_user(user_to_delete.username):
            return redirect(url_for('admin'))
        ScanLog.query.filter_by(user=user_to_delete.username).delete()
        db.session.delete(user_to_delete)
        db.session.commit()
    return redirect(url_for('admin'))


@app.route('/admin/clear_logs', methods=['POST'])
def clear_logs():
    if 'user' not in session:
        return redirect(url_for('login'))
    if not is_admin_user(session['user']):
        return redirect(url_for('dashboard'))
    ScanLog.query.delete()
    db.session.commit()
    return redirect(url_for('admin'))


# ============================================================
#  ENTRY POINT
# ============================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host='0.0.0.0', port=port, debug=False)