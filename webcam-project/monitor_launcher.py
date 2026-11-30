"""Start the security monitor on demand so GUIs run directly still log attempts."""
import socket
import subprocess
import sys
from pathlib import Path
from threading import Event, Thread

from incident_responder import responder_running

BASE = Path(__file__).resolve().parent
MONITOR_ADDRESS = ("127.0.0.1", 5005)
MONITOR_READY = "Security monitor listening on UDP 127.0.0.1:5005"


def monitor_running():
    """True if something already holds the monitor's UDP port."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(MONITOR_ADDRESS)
    except OSError:
        return True
    finally:
        probe.close()
    return False


def _forward_output(stream, ready):
    with stream:
        for line in stream:
            if line.strip() == MONITOR_READY:
                ready.set()
            try:
                print(line, end="", flush=True)
            except (OSError, ValueError, AttributeError):
                pass


def _stop(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def stop_monitor(process):
    """Terminate a monitor started by ensure_monitor, and the incident
    responder started with it (no-op for None)."""
    if process is None:
        return
    _stop(getattr(process, "responder", None))
    _stop(process)


def start_responder():
    """Start incident_responder.py unless one is already running."""
    if responder_running():
        return None
    try:
        process = subprocess.Popen(
            [sys.executable, "-u", str(BASE / "incident_responder.py")],
            cwd=BASE, stdout=subprocess.PIPE, text=True,
        )
    except OSError:
        return None
    Thread(target=_forward_output, args=(process.stdout, Event()), daemon=True).start()
    return process


def ensure_monitor(timeout=5.0):
    """Start security_monitor.py if nothing listens yet.

    Returns the Popen we started, or None if a monitor was already running
    or it failed to start (use monitor_running() to tell them apart).
    """
    if monitor_running():
        return None
    try:
        process = subprocess.Popen(
            [sys.executable, "-u", str(BASE / "security_monitor.py")],
            cwd=BASE, stdout=subprocess.PIPE, text=True,
        )
    except OSError:
        return None
    ready = Event()
    Thread(target=_forward_output, args=(process.stdout, ready), daemon=True).start()
    if ready.wait(timeout) and process.poll() is None:
        process.responder = start_responder()
        return process
    stop_monitor(process)
    return None
