import os
import re
import requests
import whois
import dns.resolver
import phonenumbers
import json
import io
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

app = Flask(__name__)
# Security: Secret Key for session management
app.secret_key = os.environ.get("SECRET_KEY", "nexus_recon_v3_secure_key")

# --- IMPROVED DATABASE CONFIGURATION ---
database_url = os.environ.get('DATABASE_URL')
if database_url:
    # Essential fix for Render's postgres:// vs postgresql://
    if database_url.startswith("postgres://"):
        database_url = database_url.replace("postgres://", "postgresql://", 1)
    app.config['SQLALCHEMY_DATABASE_URI'] = database_url
else:
    basedir = os.path.abspath(os.path.dirname(__file__))
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database.db')

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# Engine options to prevent "Connection Timeout" errors on Render's free PostgreSQL
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {"pool_pre_ping": True}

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

# --- OSINT MODULES (PRESERVED) ---
def osint_username(u):
    sites = {"Instagram": f"https://www.instagram.com/{u}/", "GitHub": f"https://github.com/{u}", "Telegram": f"https://t.me/{u}", "Reddit": f"https://www.reddit.com/user/{u}"}
    results = []
    for platform, url in sites.items():
        try:
            res = requests.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=5)
            status = "FOUND" if res.status_code == 200 else "NOT FOUND"
            results.append({"label": platform, "data": status, "url": url if status == "FOUND" else None})
        except: results.append({"label": platform, "data": "ERROR", "url": None})
    return results

def osint_email(email):
    domain = email.split('@')[-1].lower()
    results = [{"label": "Structure", "data": "Valid Syntax" if "@" in email else "Invalid"}]
    disposable = ['yopmail.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com', 'mailinator.com']
    results.append({"label": "Disposable Check", "data": "HIGH RISK" if domain in disposable else "SAFE"})
    try:
        res = requests.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}", timeout=5)
        results.append({"label": "Breach Status", "data": "PWNED" if res.status_code == 200 else "Clean"})
    except: results.append({"label": "Breach Check", "data": "Offline"})
    return results

def osint_ip(ip):
    results = []
    try:
        res = requests.get(f"http://ip-api.com/json/{ip}").json()
        if res.get('status') == 'success':
            results.extend([
                {"label": "ISP", "data": res.get('isp')},
                {"label": "Location", "data": f"{res.get('city')}, {res.get('country')}"},
                {"label": "Coordinates", "data": f"{res.get('lat')}, {res.get('lon')}"},
                {"label": "Shodan IoT", "data": "View Port Data", "url": f"https://www.shodan.io/host/{ip}"}
            ])
    except: results.append({"label": "Error", "data": "Recon Failed"})
    return results

def osint_phone(n):
    try:
        p = phonenumbers.parse(n, None)
        if not phonenumbers.is_valid_number(p): return [{"label": "Status", "data": "Invalid Number"}]
        return [
            {"label": "Location", "data": geocoder.description_for_number(p, "en")},
            {"label": "Carrier", "data": carrier.name_for_number(p, "en") or "Unknown"},
            {"label": "Format", "data": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}
        ]
    except: return [{"label": "Error", "data": "Failed"}]

def osint_whois(domain):
    try:
        # Clean the input: remove http, https, www, and paths
        clean_domain = domain.replace("https://", "").replace("http://", "").replace("www.", "").split('/')[0]
        
        # Perform the lookup
        w = whois.whois(clean_domain)
        
        results = []
        # These are the standard fields returned by the whois library
        fields_to_extract = {
            'domain_name': 'Domain Name',
            'registrar': 'Registrar',
            'whois_server': 'WHOIS Server',
            'creation_date': 'Creation Date',
            'expiration_date': 'Expiration Date',
            'emails': 'Contact Emails',
            'org': 'Organization'
        }

        for key, label in fields_to_extract.items():
            val = w.get(key)
            if val:
                # If the value is a list (common for dates/emails), take the first one or join them
                if isinstance(val, list):
                    val = val[0] if key in ['creation_date', 'expiration_date'] else ", ".join(str(v) for v in val)
                
                results.append({"label": label, "data": str(val)})

        if not results:
            return [{"label": "WHOIS", "data": "Lookup successful but returned no public data (Privacy Shield active)."}]
            
        return results

    except Exception as e:
        # Log the error for debugging
        print(f"WHOIS Error: {e}")
        return [{"label": "Error", "data": "Connection Refused or Domain Not Found"}]

def osint_dns(domain):
    results = []
    for r_type in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME']:
        try:
            answers = dns.resolver.resolve(domain, r_type)
            for rdata in answers: results.append({"label": f"DNS ({r_type})", "data": str(rdata)})
        except: continue
    return results if results else [{"label": "DNS", "data": "No Public Records"}]

def osint_dork(target):
    return [
        {"label": "Cloud Leaks", "data": "S3 Buckets", "url": f"https://www.google.com/search?q=site:s3.amazonaws.com+%22{target}%22"},
        {"label": "Admin Panels", "data": "Login Portals", "url": f"https://www.google.com/search?q=site:{target}+inurl:admin+OR+inurl:login"}
    ]

def extract_meta(path):
    results = []
    try:
        img = Image.open(path)
        exif = img._getexif()
        if exif:
            for tag, val in exif.items(): results.append({"label": TAGS.get(tag, tag), "data": str(val)})
        else: results.append({"label": "EXIF", "data": "No Metadata"})
    except: results.append({"label": "Error", "data": "Invalid File"})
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
            session.permanent = True # Keep session active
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
    
    result, target_name = [], ""
    history = ScanLog.query.filter_by(user=session['user']).order_by(ScanLog.id.desc()).limit(5).all()

    if request.method == 'POST':
        module = request.form.get('module')
        target_name = request.form.get('target', '').strip()
        
        if module == "username": result = osint_username(target_name)
        elif module == "email": result = osint_email(target_name)
        elif module == "ip": result = osint_ip(target_name)
        elif module == "phone": result = osint_phone(target_name)
        elif module == "whois": result = osint_whois(target_name)
        elif module == "dns": result = osint_dns(target_name)
        elif module == "dork": result = osint_dork(target_name)
        elif module == "metadata":
            file = request.files.get('metadata_file')
            if file:
                target_name = secure_filename(file.filename)
                path = os.path.join(app.config['UPLOAD_FOLDER'], target_name)
                file.save(path)
                result = extract_meta(path)

        db.session.add(ScanLog(user=session['user'], target=target_name, module=module))
        db.session.commit()
        
        session['last_res'] = result
        session['last_target'] = target_name
        history = ScanLog.query.filter_by(user=session['user']).order_by(ScanLog.id.desc()).limit(5).all()

    return render_template('dashboard.html', result=result, target_name=target_name, history=history)

@app.route('/export/<fmt>')
def export(fmt):
    res = session.get('last_res', [])
    target = session.get('last_target', 'nexus_report')
    operator = session.get('user', 'Unknown')
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if fmt == 'json':
        return send_file(io.BytesIO(json.dumps(res, indent=4).encode()), mimetype='application/json', as_attachment=True, download_name=f"{target}.json")
    
    buffer = io.BytesIO()
    p = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    p.setFillColorRGB(0.03, 0.04, 0.05)
    p.rect(0, height-100, width, 100, fill=1)
    p.setFillColorRGB(0.34, 0.65, 1)
    p.setFont("Helvetica-Bold", 22)
    p.drawString(50, height-50, "NEXUS RECONNAISSANCE REPORT")
    p.setFillColorRGB(1, 1, 1)
    p.setFont("Helvetica", 10)
    p.drawString(50, height-75, f"TARGET: {target.upper()} | OPERATOR: {operator}")
    
    y = height - 150
    p.setFillColorRGB(0,0,0)
    for item in res:
        if y < 80: p.showPage(); y = height - 50
        p.setFont("Helvetica-Bold", 9)
        p.drawString(55, y, str(item['label']).upper())
        p.setFont("Helvetica", 9)
        p.drawString(200, y, str(item['data'])[:75])
        y -= 20

    p.save()
    buffer.seek(0)
    return send_file(buffer, mimetype='application/pdf', as_attachment=True, download_name=f"Nexus_Report_{target}.pdf")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host='0.0.0.0', port=port)