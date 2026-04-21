#!/usr/bin/env python3
"""
IDIFFS Enhanced Launcher
Starts the original IDIFFS app with real-time enhancements injected.
Run this instead of run.py for the upgraded experience.
Original app.py and run.py are NOT modified.
"""
import os, sys, webbrowser, threading, time

# Fix Windows console encoding
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.stderr.reconfigure(encoding='utf-8', errors='replace')

os.makedirs('logs', exist_ok=True)
os.makedirs('uploads', exist_ok=True)
os.makedirs('models', exist_ok=True)
if not os.path.exists('models/__init__.py'):
    open('models/__init__.py', 'w').close()

print("")
print("+==================================================================+")
print("|     IDIFFS - ENHANCED REAL-TIME EDITION                          |")
print("|     Integrated Digital Intelligence & Forensic System            |")
print("|     Government of India - Cyber Crime Wing                       |")
print("|     Version 3.3.0-ENHANCED - Real-Time + Local AI Enabled        |")
print("+==================================================================+")
print("|  ENHANCEMENTS ACTIVE:                                            |")
print("|    [+] Live Network Threat Monitor (real-time connections)        |")
print("|    [+] Local AI Assistant (Ollama / Built-in Expert System)       |")
print("|    [+] Password Breach Checker (HIBP k-Anonymity - no key)       |")
print("|    [+] Deep System Health Telemetry                              |")
print("|    [+] Mobile Push Alerts via ntfy.sh (free, no key)             |")
print("|    [+] DNS Intelligence Lookup                                   |")
print("|    [+] Enhanced Frontend with Live Panels                        |")
print("+------------------------------------------------------------------+")
print("|  Emergency Helpline: 1930 | Police: 100 | Emergency: 112         |")
print("+==================================================================+")
print("")
print("Starting ENHANCED IDIFFS server on http://localhost:5000 ...")
print("Enhanced Dashboard: http://localhost:5000/enhanced")
print("Press CTRL+C to stop the server")
print("")

def open_browser():
    time.sleep(1.5)
    webbrowser.open('http://localhost:5000')

t = threading.Thread(target=open_browser, daemon=True)
t.start()

# Import the ORIGINAL app (untouched)
from app import app

# Register enhancement blueprint
from enhancements.realtime_routes import enhancements_bp
app.register_blueprint(enhancements_bp)

# Serve the enhanced frontend template
from flask import render_template_string
import os as _os

@app.route('/enhanced')
def enhanced_dashboard():
    """Serve the enhanced overlay page."""
    tmpl_path = _os.path.join(_os.path.dirname(__file__), 'templates', 'enhanced_overlay.html')
    if _os.path.exists(tmpl_path):
        with open(tmpl_path, 'r', encoding='utf-8') as f:
            return render_template_string(f.read())
    return "Enhanced overlay not found", 404

print("[ENHANCED] Blueprint registered: /api/enhanced/*")
print("[ENHANCED] Enhanced dashboard: http://localhost:5000/enhanced")
print("-" * 68)

app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
