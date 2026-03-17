"import os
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
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from datetime import datetime
from urllib.parse import urlparse

app = Flask(__name__)
# Security: Secret Key for session management
app.secret_key = os.environ.get(\"SECRET_KEY\", \"nexus_recon_v3_secure_key\")

# --- IMPROVED DATABASE CONFIGURATION ---
database_url = os.environ.get('DATABASE_URL')
if database_url:
    # Essential fix for Render's postgres:// vs postgresql://
    if database_url.startswith(\"postgres://\"):
        database_url = database_url.replace(\"postgres://\", \"postgresql://\", 1)
    app.config['SQLALCHEMY_DATABASE_URI'] = database_url
else:
    basedir = os.path.abspath(os.path.dirname(__file__))
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database.db')

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# Engine options to prevent \"Connection Timeout\" errors on Render's free PostgreSQL
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {\"pool_pre_ping\": True}

app.config['UPLOAD_FOLDER'] = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'uploads')
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

db = SQLAlchemy(app)

# --- MODELS ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class ScanLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user = db.Column(db.String(50))
    target = db.Column(db.String(100))
    module = db.Column(db.String(50))

# Initialize database tables
with app.app_context():
    db.create_all()

# --- HELPER FUNCTIONS ---
def clean_domain(domain):
    \"\"\"Clean and normalize domain input\"\"\"
    domain = domain.lower().strip()
    # Remove protocol
    domain = re.sub(r'^https?://', '', domain)
    # Remove www
    domain = re.sub(r'^www\.', '', domain)
    # Remove path and query
    domain = domain.split('/')[0].split('?')[0]
    # Remove port
    domain = domain.split(':')[0]
    return domain

def get_shodan_api_key():
    \"\"\"Get Shodan API key from environment\"\"\"
    return os.environ.get('SHODAN_API_KEY', '')

# --- OSINT MODULES ---

def osint_username(u):
    \"\"\"Enhanced username OSINT across multiple platforms\"\"\"
    sites = {
        \"Instagram\": f\"https://www.instagram.com/{u}/\",
        \"GitHub\": f\"https://github.com/{u}\",
        \"Telegram\": f\"https://t.me/{u}\",
        \"Reddit\": f\"https://www.reddit.com/user/{u}\",
        \"Twitter/X\": f\"https://x.com/{u}\",
        \"TikTok\": f\"https://www.tiktok.com/@{u}\",
        \"YouTube\": f\"https://www.youtube.com/@{u}\",
        \"Medium\": f\"https://medium.com/@{u}\",
        \"Pinterest\": f\"https://www.pinterest.com/{u}\",
        \"LinkedIn\": f\"https://www.linkedin.com/in/{u}\"
    }
    results = []
    for platform, url in sites.items():
        try:
            res = requests.get(url, headers={\"User-Agent\": \"Mozilla/5.0\"}, timeout=5, allow_redirects=True)
            # More intelligent detection
            if res.status_code == 200 and len(res.content) > 1000:
                status = \"FOUND\"
            else:
                status = \"NOT FOUND\"
            results.append({\"label\": platform, \"data\": status, \"url\": url if status == \"FOUND\" else None})
        except:
            results.append({\"label\": platform, \"data\": \"TIMEOUT\", \"url\": None})
    return results

def osint_email(email):
    \"\"\"Enhanced email intelligence gathering\"\"\"
    domain = email.split('@')[-1].lower()
    results = [{\"label\": \"Structure\", \"data\": \"Valid Syntax\" if \"@\" in email and \".\" in domain else \"Invalid\"}]
    
    # Disposable email check
    disposable = ['yopmail.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com', 'mailinator.com', 
                  'temp-mail.org', 'throwaway.email', 'getnada.com']
    results.append({\"label\": \"Disposable Check\", \"data\": \"HIGH RISK\" if domain in disposable else \"SAFE\"})
    
    # Have I Been Pwned check
    try:
        res = requests.get(f\"https://haveibeenpwned.com/api/v3/breachedaccount/{email}\", timeout=5)
        if res.status_code == 200:
            breaches = res.json()
            results.append({\"label\": \"Breach Status\", \"data\": f\"PWNED in {len(breaches)} breaches\"})
        else:
            results.append({\"label\": \"Breach Status\", \"data\": \"Clean\"})
    except:
        results.append({\"label\": \"Breach Check\", \"data\": \"Service Offline\"})
    
    # Email domain info
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        mx_records = [str(rdata.exchange) for rdata in answers]
        results.append({\"label\": \"Mail Server\", \"data\": mx_records[0] if mx_records else \"None\"})
    except:
        results.append({\"label\": \"Mail Server\", \"data\": \"No MX Record\"})
    
    return results

def osint_ip(ip):
    \"\"\"Enhanced IP intelligence with geolocation and threat data\"\"\"
    results = []
    
    # IP Geolocation
    try:
        res = requests.get(f\"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,city,zip,lat,lon,isp,org,as,mobile,proxy,hosting\", timeout=5).json()
        if res.get('status') == 'success':
            results.extend([
                {\"label\": \"ISP\", \"data\": res.get('isp', 'Unknown')},
                {\"label\": \"Organization\", \"data\": res.get('org', 'Unknown')},
                {\"label\": \"Location\", \"data\": f\"{res.get('city', 'Unknown')}, {res.get('region', '')}, {res.get('country', 'Unknown')}\"},
                {\"label\": \"Coordinates\", \"data\": f\"{res.get('lat')}, {res.get('lon')}\"},
                {\"label\": \"ZIP Code\", \"data\": res.get('zip', 'N/A')},
                {\"label\": \"AS Number\", \"data\": res.get('as', 'N/A')},
                {\"label\": \"Type\", \"data\": \"Mobile\" if res.get('mobile') else (\"Proxy\" if res.get('proxy') else (\"Hosting\" if res.get('hosting') else \"Residential\"))},
            ])
    except:
        results.append({\"label\": \"Geolocation\", \"data\": \"Lookup Failed\"})
    
    # Shodan Link
    results.append({\"label\": \"Shodan IoT Scan\", \"data\": \"View Exposed Ports & Services\", \"url\": f\"https://www.shodan.io/host/{ip}\"})
    
    # Reverse DNS
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        results.append({\"label\": \"Reverse DNS\", \"data\": hostname})
    except:
        results.append({\"label\": \"Reverse DNS\", \"data\": \"No PTR Record\"})
    
    return results

def osint_phone(n):
    \"\"\"Phone number intelligence\"\"\"
    try:
        p = phonenumbers.parse(n, None)
        if not phonenumbers.is_valid_number(p):
            return [{\"label\": \"Status\", \"data\": \"Invalid Number\"}]
        
        return [
            {\"label\": \"Valid\", \"data\": \"Yes\"},
            {\"label\": \"Country\", \"data\": phonenumbers.region_code_for_number(p)},
            {\"label\": \"Location\", \"data\": geocoder.description_for_number(p, \"en\") or \"Unknown\"},
            {\"label\": \"Carrier\", \"data\": carrier.name_for_number(p, \"en\") or \"Unknown\"},
            {\"label\": \"Type\", \"data\": \"Mobile\" if phonenumbers.number_type(p) == 1 else \"Fixed Line\" if phonenumbers.number_type(p) == 0 else \"Other\"},
            {\"label\": \"International Format\", \"data\": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)},
            {\"label\": \"E164 Format\", \"data\": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164)}
        ]
    except Exception as e:
        return [{\"label\": \"Error\", \"data\": f\"Parse Failed: {str(e)}\"}]

def osint_whois(domain):
    \"\"\"
    FIXED WHOIS FUNCTION - Multi-method approach with fallbacks
    This fixes the connection issues by trying multiple methods
    \"\"\"
    clean = clean_domain(domain)
    results = []
    
    # Method 1: Try python-whois library
    try:
        w = whois.whois(clean)
        
        # Extract available fields
        if w.domain_name:
            domain_name = w.domain_name[0] if isinstance(w.domain_name, list) else w.domain_name
            results.append({\"label\": \"Domain Name\", \"data\": str(domain_name)})
        
        if w.registrar:
            results.append({\"label\": \"Registrar\", \"data\": str(w.registrar)})
        
        if w.creation_date:
            creation = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            results.append({\"label\": \"Created\", \"data\": str(creation)})
        
        if w.expiration_date:
            expiry = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
            results.append({\"label\": \"Expires\", \"data\": str(expiry)})
        
        if w.updated_date:
            updated = w.updated_date[0] if isinstance(w.updated_date, list) else w.updated_date
            results.append({\"label\": \"Updated\", \"data\": str(updated)})
        
        if w.name_servers:
            ns_list = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers]
            results.append({\"label\": \"Name Servers\", \"data\": \", \".join(str(ns) for ns in ns_list[:3])})
        
        if w.status:
            status = w.status if isinstance(w.status, list) else [w.status]
            results.append({\"label\": \"Status\", \"data\": status[0] if status else \"Unknown\"})
        
        if w.emails:
            emails = w.emails if isinstance(w.emails, list) else [w.emails]
            results.append({\"label\": \"Contact\", \"data\": \", \".join(emails[:2])})
        
        if w.org:
            results.append({\"label\": \"Organization\", \"data\": str(w.org)})
        
        # If we got results, return them
        if results:
            return results
            
    except Exception as e:
        print(f\"Python-whois failed: {e}\")
    
    # Method 2: Try system whois command (more reliable)
    try:
        result = subprocess.run(['whois', clean], capture_output=True, text=True, timeout=10)
        if result.returncode == 0 and result.stdout:
            whois_text = result.stdout
            
            # Parse key information
            patterns = {
                \"Domain Name\": r\"Domain Name:\s*(.+)\",
                \"Registrar\": r\"Registrar:\s*(.+)\",
                \"Creation Date\": r\"Creation Date:\s*(.+)\",
                \"Expiry Date\": r\"Registry Expiry Date:\s*(.+)\",
                \"Updated Date\": r\"Updated Date:\s*(.+)\",
                \"Status\": r\"Domain Status:\s*(.+)\",
                \"Name Server\": r\"Name Server:\s*(.+)\"
            }
            
            for label, pattern in patterns.items():
                matches = re.findall(pattern, whois_text, re.IGNORECASE)
                if matches:
                    # Take first match or combine multiple name servers
                    if label == \"Name Server\" and len(matches) > 1:
                        results.append({\"label\": label, \"data\": \", \".join(matches[:3])})
                    else:
                        results.append({\"label\": label, \"data\": matches[0].strip()})
            
            if results:
                return results
    except subprocess.TimeoutExpired:
        print(\"System whois timeout\")
    except FileNotFoundError:
        print(\"System whois command not found\")
    except Exception as e:
        print(f\"System whois failed: {e}\")
    
    # Method 3: Try alternative WHOIS API
    try:
        api_url = f\"https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=at_00000000000000000000000000000&domainName={clean}&outputFormat=json\"
        # Note: This is a demo key, users should get their own for production
        res = requests.get(api_url, timeout=10)
        if res.status_code == 200:
            data = res.json()
            if 'WhoisRecord' in data:
                record = data['WhoisRecord']
                if 'registryData' in record:
                    reg = record['registryData']
                    results.append({\"label\": \"Domain\", \"data\": record.get('domainName', clean)})
                    results.append({\"label\": \"Registrar\", \"data\": reg.get('registrarName', 'Unknown')})
                    results.append({\"label\": \"Created\", \"data\": reg.get('createdDate', 'N/A')})
                    results.append({\"label\": \"Expires\", \"data\": reg.get('expiresDate', 'N/A')})
                    
                    if results:
                        return results
    except Exception as e:
        print(f\"API whois failed: {e}\")
    
    # If all methods failed
    if not results:
        return [
            {\"label\": \"WHOIS Status\", \"data\": \"Unable to retrieve WHOIS data\"},
            {\"label\": \"Possible Reasons\", \"data\": \"Domain privacy enabled, invalid domain, or rate limiting\"},
            {\"label\": \"Suggestion\", \"data\": f\"Try manual lookup at whois.domaintools.com/{clean}\", \"url\": f\"https://whois.domaintools.com/{clean}\"}
        ]
    
    return results

def osint_dns(domain):
    \"\"\"Enhanced DNS reconnaissance\"\"\"
    clean = clean_domain(domain)
    results = []
    
    record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'CAA']
    
    for r_type in record_types:
        try:
            answers = dns.resolver.resolve(clean, r_type)
            for rdata in answers:
                results.append({\"label\": f\"DNS ({r_type})\", \"data\": str(rdata)})
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            results.append({\"label\": \"DNS Error\", \"data\": \"Domain does not exist\"})
            break
        except:
            continue
    
    # Check DNSSEC
    try:
        answers = dns.resolver.resolve(clean, 'DNSKEY')
        results.append({\"label\": \"DNSSEC\", \"data\": \"Enabled ✓\"})
    except:
        results.append({\"label\": \"DNSSEC\", \"data\": \"Not Enabled\"})
    
    return results if results else [{\"label\": \"DNS\", \"data\": \"No Public Records Found\"}]

def osint_dork(target):
    \"\"\"Google dork queries for target\"\"\"
    clean = clean_domain(target)
    return [
        {\"label\": \"Cloud Leaks\", \"data\": \"AWS S3 Buckets\", \"url\": f\"https://www.google.com/search?q=site:s3.amazonaws.com+%22{clean}%22\"},
        {\"label\": \"Admin Panels\", \"data\": \"Login Portals\", \"url\": f\"https://www.google.com/search?q=site:{clean}+inurl:admin+OR+inurl:login\"},
        {\"label\": \"Directories\", \"data\": \"Open Directories\", \"url\": f\"https://www.google.com/search?q=site:{clean}+intitle:index.of\"},
        {\"label\": \"Files\", \"data\": \"Exposed Documents\", \"url\": f\"https://www.google.com/search?q=site:{clean}+ext:pdf+OR+ext:doc+OR+ext:xls\"},
        {\"label\": \"Config Files\", \"data\": \"Configuration Leaks\", \"url\": f\"https://www.google.com/search?q=site:{clean}+ext:env+OR+ext:config+OR+ext:conf\"},
        {\"label\": \"Subdomains\", \"data\": \"Find Subdomains\", \"url\": f\"https://www.google.com/search?q=site:*.{clean}\"},
        {\"label\": \"GitHub\", \"data\": \"Code Repositories\", \"url\": f\"https://github.com/search?q={clean}&type=code\"}
    ]

def osint_ssl(domain):
    \"\"\"SSL/TLS Certificate Information\"\"\"
    clean = clean_domain(domain)
    results = []
    
    try:
        context = ssl.create_default_context()
        with socket.create_connection((clean, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=clean) as ssock:
                cert = ssock.getpeercert()
                
                results.append({\"label\": \"Subject\", \"data\": dict(x[0] for x in cert['subject'])['commonName']})
                results.append({\"label\": \"Issuer\", \"data\": dict(x[0] for x in cert['issuer'])['commonName']})
                results.append({\"label\": \"Valid From\", \"data\": cert['notBefore']})
                results.append({\"label\": \"Valid Until\", \"data\": cert['notAfter']})
                results.append({\"label\": \"Version\", \"data\": cert['version']})
                results.append({\"label\": \"Serial Number\", \"data\": cert['serialNumber']})
                
                if 'subjectAltName' in cert:
                    sans = [x[1] for x in cert['subjectAltName']]
                    results.append({\"label\": \"Alt Names\", \"data\": \", \".join(sans[:5])})
                
    except Exception as e:
        results.append({\"label\": \"SSL Error\", \"data\": f\"Unable to retrieve certificate: {str(e)}\"})
    
    return results

def osint_headers(url):
    \"\"\"HTTP Headers Security Analysis\"\"\"
    if not url.startswith('http'):
        url = f\"https://{url}\"
    
    results = []
    
    try:
        res = requests.get(url, timeout=10, allow_redirects=True)
        headers = res.headers
        
        # Security Headers Check
        security_headers = {
            'Strict-Transport-Security': 'HSTS',
            'Content-Security-Policy': 'CSP',
            'X-Frame-Options': 'Clickjacking Protection',
            'X-Content-Type-Options': 'MIME Sniffing Protection',
            'X-XSS-Protection': 'XSS Protection',
            'Referrer-Policy': 'Referrer Policy',
            'Permissions-Policy': 'Permissions Policy'
        }
        
        for header, desc in security_headers.items():
            if header in headers:
                results.append({\"label\": f\"{desc} ✓\", \"data\": headers[header][:100]})
            else:
                results.append({\"label\": f\"{desc} ✗\", \"data\": \"Not Set (Vulnerable)\"})
        
        # Server info
        if 'Server' in headers:
            results.append({\"label\": \"Server\", \"data\": headers['Server']})
        
        if 'X-Powered-By' in headers:
            results.append({\"label\": \"Technology\", \"data\": headers['X-Powered-By']})
        
        # Response info
        results.append({\"label\": \"Status Code\", \"data\": str(res.status_code)})
        results.append({\"label\": \"Final URL\", \"data\": res.url})
        
    except Exception as e:
        results.append({\"label\": \"Error\", \"data\": f\"Unable to fetch headers: {str(e)}\"})
    
    return results

def osint_subdomain(domain):
    \"\"\"Subdomain enumeration using multiple methods\"\"\"
    clean = clean_domain(domain)
    results = []
    subdomains = set()
    
    # Method 1: Common subdomain wordlist
    common_subs = ['www', 'mail', 'ftp', 'smtp', 'pop', 'ns1', 'ns2', 'admin', 'blog', 
                   'dev', 'staging', 'test', 'api', 'portal', 'shop', 'store', 'mobile', 
                   'app', 'vpn', 'remote', 'cdn', 'assets', 'static', 'secure']
    
    for sub in common_subs:
        try:
            full_domain = f\"{sub}.{clean}\"
            answers = dns.resolver.resolve(full_domain, 'A')
            if answers:
                ip = str(answers[0])
                subdomains.add(f\"{full_domain} → {ip}\")
        except:
            continue
    
    # Method 2: Certificate Transparency Logs (crt.sh)
    try:
        res = requests.get(f\"https://crt.sh/?q=%.{clean}&output=json\", timeout=10)
        if res.status_code == 200:
            data = res.json()
            for entry in data[:20]:  # Limit to 20
                name = entry.get('name_value', '').strip()
                if name and not name.startswith('*'):
                    subdomains.add(name)
    except:
        pass
    
    if subdomains:
        for sub in sorted(list(subdomains)[:15]):  # Limit output
            results.append({\"label\": \"Subdomain\", \"data\": sub})
    else:
        results.append({\"label\": \"Subdomains\", \"data\": \"No subdomains discovered\"})
    
    return results

def osint_shodan(ip):
    \"\"\"Shodan API integration for IoT/Port scanning\"\"\"
    api_key = get_shodan_api_key()
    
    if not api_key or api_key == '':
        return [
            {\"label\": \"Shodan\", \"data\": \"API Key Not Configured\"},
            {\"label\": \"Manual Lookup\", \"data\": \"View on Shodan\", \"url\": f\"https://www.shodan.io/host/{ip}\"}
        ]
    
    results = []
    try:
        res = requests.get(f\"https://api.shodan.io/shodan/host/{ip}?key={api_key}\", timeout=10)
        if res.status_code == 200:
            data = res.json()
            
            results.append({\"label\": \"IP\", \"data\": data.get('ip_str', ip)})
            results.append({\"label\": \"Organization\", \"data\": data.get('org', 'Unknown')})
            results.append({\"label\": \"OS\", \"data\": data.get('os', 'Unknown')})
            results.append({\"label\": \"Open Ports\", \"data\": \", \".join(map(str, data.get('ports', [])))})
            results.append({\"label\": \"Hostnames\", \"data\": \", \".join(data.get('hostnames', ['None']))})
            results.append({\"label\": \"Vulnerabilities\", \"data\": f\"{len(data.get('vulns', []))} CVEs Found\" if data.get('vulns') else \"None Detected\"})
            
            # Show first few services
            for service in data.get('data', [])[:3]:
                port = service.get('port', 'Unknown')
                product = service.get('product', service.get('_shodan', {}).get('module', 'Unknown'))
                results.append({\"label\": f\"Port {port}\", \"data\": product})
        else:
            results.append({\"label\": \"Shodan Error\", \"data\": f\"API returned status {res.status_code}\"})
    
    except Exception as e:
        results.append({\"label\": \"Shodan Error\", \"data\": str(e)})
    
    return results

def extract_meta(path):
    \"\"\"Enhanced metadata extraction from images\"\"\"
    results = []
    try:
        img = Image.open(path)
        
        # Basic image info
        results.append({\"label\": \"Format\", \"data\": img.format})
        results.append({\"label\": \"Size\", \"data\": f\"{img.size[0]}x{img.size[1]}\"})
        results.append({\"label\": \"Mode\", \"data\": img.mode})
        
        # EXIF data
        exif = img._getexif()
        if exif:
            for tag, val in exif.items():
                tag_name = TAGS.get(tag, tag)
                # Skip binary data
                if isinstance(val, bytes):
                    continue
                results.append({\"label\": str(tag_name), \"data\": str(val)[:200]})
        else:
            results.append({\"label\": \"EXIF\", \"data\": \"No metadata found (may be stripped)\"})
    except Exception as e:
        results.append({\"label\": \"Error\", \"data\": f\"Failed to process: {str(e)}\"})
    
    return results

# --- ROUTES ---
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        uname = request.form.get('username')
        pword = request.form.get('password')
        user = User.query.filter_by(username=uname).first()
        if user and check_password_hash(user.password, pword):
            session['user'] = uname
            session.permanent = True
            return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        uname = request.form.get('username')
        pword = request.form.get('password')
        if not User.query.filter_by(username=uname).first():
            db.session.add(User(username=uname, password=generate_password_hash(pword, method='scrypt')))
            db.session.commit()
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    result, target_name = [], \"\"
    history = ScanLog.query.filter_by(user=session['user']).order_by(ScanLog.id.desc()).limit(5).all()

    if request.method == 'POST':
        module = request.form.get('module')
        target_name = request.form.get('target', '').strip()
        
        # Route to appropriate module
        if module == \"username\":
            result = osint_username(target_name)
        elif module == \"email\":
            result = osint_email(target_name)
        elif module == \"ip\":
            result = osint_ip(target_name)
        elif module == \"phone\":
            result = osint_phone(target_name)
        elif module == \"whois\":
            result = osint_whois(target_name)
        elif module == \"dns\":
            result = osint_dns(target_name)
        elif module == \"dork\":
            result = osint_dork(target_name)
        elif module == \"ssl\":
            result = osint_ssl(target_name)
        elif module == \"headers\":
            result = osint_headers(target_name)
        elif module == \"subdomain\":
            result = osint_subdomain(target_name)
        elif module == \"shodan\":
            result = osint_shodan(target_name)
        elif module == \"metadata\":
            file = request.files.get('metadata_file')
            if file:
                target_name = secure_filename(file.filename)
                path = os.path.join(app.config['UPLOAD_FOLDER'], target_name)
                file.save(path)
                result = extract_meta(path)

        # Log the scan
        db.session.add(ScanLog(user=session['user'], target=target_name, module=module))
        db.session.commit()
        
        # Store in session for export
        session['last_res'] = result
        session['last_target'] = target_name
        
        # Refresh history
        history = ScanLog.query.filter_by(user=session['user']).order_by(ScanLog.id.desc()).limit(5).all()

    return render_template('dashboard.html', result=result, target_name=target_name, history=history)

@app.route('/export/<fmt>')
def export(fmt):
    res = session.get('last_res', [])
    target = session.get('last_target', 'nexus_report')
    operator = session.get('user', 'Unknown')
    timestamp = datetime.now().strftime(\"%Y-%m-%d %H:%M:%S\")

    if fmt == 'json':
        export_data = {
            \"target\": target,
            \"operator\": operator,
            \"timestamp\": timestamp,
            \"results\": res
        }
        return send_file(
            io.BytesIO(json.dumps(export_data, indent=4).encode()),
            mimetype='application/json',
            as_attachment=True,
            download_name=f\"NexusRecon_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json\"
        )
    
    # PDF Export
    buffer = io.BytesIO()
    p = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    
    # Header
    p.setFillColorRGB(0.03, 0.04, 0.05)
    p.rect(0, height-100, width, 100, fill=1)
    p.setFillColorRGB(0.34, 0.65, 1)
    p.setFont(\"Helvetica-Bold\", 22)
    p.drawString(50, height-40, \"NEXUS RECONNAISSANCE REPORT\")
    p.setFillColorRGB(1, 1, 1)
    p.setFont(\"Helvetica\", 10)
    p.drawString(50, height-60, f\"TARGET: {target.upper()}\")
    p.drawString(50, height-75, f\"OPERATOR: {operator} | TIMESTAMP: {timestamp}\")
    
    # Content
    y = height - 140
    p.setFillColorRGB(0, 0, 0)
    
    for item in res:
        if y < 80:
            p.showPage()
            y = height - 50
        
        p.setFont(\"Helvetica-Bold\", 10)
        p.drawString(55, y, str(item['label']).upper())
        p.setFont(\"Helvetica\", 9)
        
        # Wrap long text
        data_text = str(item['data'])[:150]
        p.drawString(200, y, data_text)
        
        if item.get('url'):
            p.setFont(\"Helvetica\", 8)
            p.setFillColorRGB(0, 0, 1)
            p.drawString(200, y-12, f\"URL: {item['url'][:60]}\")
            p.setFillColorRGB(0, 0, 0)
            y -= 12
        
        y -= 25
    
    # Footer
    p.setFont(\"Helvetica-Oblique\", 8)
    p.setFillColorRGB(0.5, 0.5, 0.5)
    p.drawString(50, 30, f\"Generated by NexusRecon v3 | {timestamp}\")
    
    p.save()
    buffer.seek(0)
    
    return send_file(
        buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f\"NexusRecon_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf\"
    )

if __name__ == \"__main__\":
    port = int(os.environ.get(\"PORT\", 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
"