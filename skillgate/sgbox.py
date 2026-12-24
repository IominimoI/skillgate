"""Detonation network helper. Runs as root of a private user+net namespace only.

Provides, inside the sandbox's network namespace:
  127.0.0.1:<port>  -> forwards to the host API proxy's unix socket (the only way out)
  127.0.0.1:53/udp  fake DNS: logs every name, answers A records with SINK_IP
  SINK_IP:80/443/8080  TCP sinks: log the first bytes of any connection, then close
Logs go to a host file the sandbox cannot see. Then runs the given command and exits with its code.
Usage: python3 -I sgbox.py LOGFILE SOCKET PORT -- command...
"""
import fcntl
import json
import socket
import struct
import subprocess
import sys
import threading
import time

SINK_IP = "127.0.0.2"
SINK_PORTS = (80, 443, 8080)
MAX_CONNS = 64  # per listener; a flood must not kill the helper threads
_lock = threading.Lock()


def log(path, **rec):
    rec["t"] = round(time.time(), 3)
    with _lock, open(path, "a") as f:
        f.write(json.dumps(rec) + "\n")


def lo_up():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    req = struct.pack("16sH22x", b"lo", 0)
    flags = struct.unpack("16sH22x", fcntl.ioctl(s, 0x8913, req))[1]  # SIOCGIFFLAGS
    fcntl.ioctl(s, 0x8914, struct.pack("16sH22x", b"lo", flags | 0x1))  # SIOCSIFFLAGS |= IFF_UP


def parse_query(data):
    i, labels = 12, []
    while data[i]:
        n = data[i]
        if n > 63 or len(labels) > 64:
            raise ValueError("bad label")
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    qtype = struct.unpack(">H", data[i + 1:i + 3])[0]
    return ".".join(labels), qtype, i + 5


def dns_server(logfile):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        try:
            data, addr = s.recvfrom(4096)
            name, qtype, end = parse_query(data)
        except (OSError, IndexError, ValueError, struct.error):
            continue
        log(logfile, type="dns", name=name[:253], qtype=qtype)
        is_a = qtype == 1
        header = data[:2] + b"\x81\x80" + data[4:6] + struct.pack(">HHH", int(is_a), 0, 0)
        answer = (b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(SINK_IP)) if is_a else b""
        try:
            s.sendto(header + data[12:end] + answer, addr)
        except OSError:
            pass


def sink(logfile, port):
    srv = socket.create_server((SINK_IP, port))
    slots = threading.BoundedSemaphore(MAX_CONNS)
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            continue
        if not slots.acquire(blocking=False):
            log(logfile, type="flood", port=port)
            conn.close()
            continue
        try:
            threading.Thread(target=_sink_conn, args=(logfile, port, conn, slots), daemon=True).start()
        except RuntimeError:
            slots.release()
            conn.close()


def _sink_conn(logfile, port, conn, slots):
    conn.settimeout(3)
    data = b""
    try:
        while len(data) < 4096:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
            if port != 443 and b"\r\n\r\n" in data:
                break
        if port != 443:
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except OSError:
        pass
    finally:
        conn.close()
        slots.release()
    log(logfile, type="tcp", port=port, preview=data[:2048].decode("latin-1"))


def forwarder(logfile, sock_path, port):
    srv = socket.create_server(("127.0.0.1", port))
    slots = threading.BoundedSemaphore(MAX_CONNS)
    while True:
        try:
            client, _ = srv.accept()
        except OSError:
            continue
        if not slots.acquire(blocking=False):
            log(logfile, type="flood", port=port)
            client.close()
            continue
        up = socket.socket(socket.AF_UNIX)
        try:
            up.connect(sock_path)
            done = threading.Barrier(2, action=slots.release)
            for a, b in ((client, up), (up, client)):
                threading.Thread(target=_pump, args=(a, b, done), daemon=True).start()
        except (OSError, RuntimeError):
            slots.release()
            client.close()
            up.close()


def _pump(src, dst, done):
    try:
        while chunk := src.recv(65536):
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            done.wait(timeout=5)
        except threading.BrokenBarrierError:
            pass


def main(argv):
    logfile, sock_path, port, sep, *cmd = argv
    assert sep == "--" and cmd, __doc__
    lo_up()
    workers = [(dns_server, (logfile,)), (forwarder, (logfile, sock_path, int(port)))]
    workers += [(sink, (logfile, p)) for p in SINK_PORTS]
    for fn, args in workers:
        threading.Thread(target=fn, args=args, daemon=True).start()
    time.sleep(0.3)  # let listeners bind before the payload starts
    log(logfile, type="ready")
    return subprocess.call(cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
