from flask import Flask, render_template, request, jsonify
import socket
import threading
import ipaddress

import time
app = Flask(__name__)

def scan_port(ip, port, results):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex((ip, port)) == 0:
                # Identify service name if possible
                try:
                    service = socket.getservbyport(port)
                except Exception:
                    service = 'Unknown'
                results.append((port, service))
    except Exception:
        pass

def is_valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def is_valid_network(network):
    try:
        ipaddress.ip_network(network, strict=False)
        return True
    except ValueError:
        return False


@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')

# AJAX endpoint for scanning
@app.route('/scan', methods=['POST'])
def scan():
    target = request.form.get('target')
    start_port = request.form.get('start_port')
    end_port = request.form.get('end_port')
    error = None
    progress = []
    try:
        start_port = int(start_port)
        end_port = int(end_port)
        if start_port < 0 or end_port > 65535 or start_port > end_port:
            return jsonify({'error': 'Invalid port range. Start port must be less than or equal to end port, and both between 0-65535.'})
    except Exception:
        return jsonify({'error': 'Invalid port range. Please enter valid numbers.'})

    hosts = []
    if is_valid_ip(target):
        hosts = [target]
    elif is_valid_network(target):
        hosts = [str(ip) for ip in ipaddress.ip_network(target, strict=False).hosts()]
    else:
        return jsonify({'error': 'Invalid IP address or network.'})

    scan_results = []
    for host in hosts:
        open_ports = []
        threads = []
        progress.append(f'Scanning host {host}...')
        for port in range(start_port, end_port + 1):
            t = threading.Thread(target=scan_port, args=(host, port, open_ports))
            threads.append(t)
            t.start()
        for t in threads:
            t.join()
        open_ports_sorted = sorted(open_ports, key=lambda x: x[0])
        scan_results.append({'host': host, 'open_ports': open_ports_sorted})
    return jsonify({'results': scan_results, 'start_port': start_port, 'end_port': end_port})

if __name__ == '__main__':
    app.run(debug=True)
