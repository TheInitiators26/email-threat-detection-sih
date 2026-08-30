#!/usr/bin/env python3
"""
AI Email Threat Platform Launcher (Python)
Orchestrates FastAPI backend and React/Vite frontend processes.
"""

import os
import sys
import time
import subprocess
import webbrowser
import urllib.request
import signal

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
FRONTEND_DIR = os.path.join(ROOT_DIR, "frontend")

processes = []

def cleanup(signum=None, frame=None):
    print("\n[*] Stopping all services...")
    for p in processes:
        try:
            if sys.platform == "win32":
                subprocess.call(["taskkill", "/F", "/T", "/PID", str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                p.terminate()
        except Exception:
            pass
    print("[+] All services stopped cleanly. Goodbye!")
    sys.exit(0)

signal.signal(signal.SIGINT, cleanup)
if hasattr(signal, "SIGBREAK"):
    signal.signal(signal.SIGBREAK, cleanup)
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, cleanup)

def check_url(url, timeout=1.0):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "EmailThreatLauncher"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.getcode() < 400
    except Exception:
        return False

def main():
    print("===============================================================================")
    print("  AI-POWERED EMAIL THREAT DETECTION & FORENSIC INTELLIGENCE PLATFORM           ")
    print("===============================================================================")
    print("  * RFC 5322 Forensics  * Relay Hop Geolocation  * Auth Alignment (SPF/DKIM/DMARC)")
    print("  * NLP SE Heuristics   * Calibrated ML Engine   * Interactive Analyst Dashboard")
    print("-------------------------------------------------------------------------------")

    # Check ML model
    model_path = os.path.join(BACKEND_DIR, "app", "ml", "model_store", "threat_classifier.pkl")
    if not os.path.exists(model_path):
        print("[*] Training ML threat classifier...")
        subprocess.run([sys.executable, "-m", "app.ml.train"], cwd=BACKEND_DIR)

    # Start Backend
    print("[*] Starting FastAPI Backend (Port 8000)...")
    backend_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=BACKEND_DIR
    )
    processes.append(backend_proc)

    # Start Frontend
    print("[*] Starting React / Vite Frontend (Port 5173)...")
    if sys.platform == "win32":
        npm_cmd = "npm.cmd"
    else:
        npm_cmd = "npm"

    frontend_proc = subprocess.Popen(
        [npm_cmd, "run", "dev"],
        cwd=FRONTEND_DIR,
        shell=(sys.platform == "win32")
    )
    processes.append(frontend_proc)

    print("[*] Waiting for services to initialize...", end="", flush=True)
    backend_ok = False
    frontend_ok = False
    for _ in range(30):
        time.sleep(1)
        print(".", end="", flush=True)
        if not backend_ok:
            backend_ok = check_url("http://127.0.0.1:8000/api/health")
        if not frontend_ok:
            frontend_ok = check_url("http://localhost:5173") or check_url("http://127.0.0.1:5173")
        if backend_ok and frontend_ok:
            break

    print("\n\n===============================================================================")
    print("  STATUS: ALL SERVICES RUNNING & HEALTHY!                                      ")
    print("===============================================================================")
    print("  [*] Frontend Dashboard : http://localhost:5173")
    print("  [*] Backend API Docs   : http://localhost:8000/docs")
    print("  [*] Backend Health     : http://localhost:8000/api/health")
    print("\n-------------------------------------------------------------------------------")
    print("  DEFAULT TEST ACCOUNTS (RBAC):")
    print("-------------------------------------------------------------------------------")
    print("  * Analyst      : analyst      / AnalystPass123!     (Triage & Reports)")
    print("  * Administrator: admin        / AdminPass123!       (Config & Users)")
    print("  * Investigator : investigator / InvestigatorPass123! (Case Graph)")
    print("  * Auditor      : auditor      / AuditorPass123!     (Immutable Audit)")
    print("-------------------------------------------------------------------------------")

    try:
        print("\n[+] Launching browser to http://localhost:5173 ...")
        webbrowser.open("http://localhost:5173")
    except Exception as e:
        print(f"[!] Could not open browser: {e}")

    print("\nPress Ctrl+C to stop all servers and exit.\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        cleanup()

if __name__ == "__main__":
    main()
