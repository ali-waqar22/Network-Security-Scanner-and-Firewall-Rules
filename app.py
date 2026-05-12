from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from scanner import run_scan
from firewall import FirewallRule, apply_rules
import subprocess
import atexit

os_firewall_rules = []

def cleanup_os_firewall_rules():
    """Removes all OS-level firewall rules added by this tool."""
    for rule_name in os_firewall_rules:
        subprocess.run(f'netsh advfirewall firewall delete rule name="{rule_name}"', shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os_firewall_rules.clear()

atexit.register(cleanup_os_firewall_rules)

def add_os_rule(action, protocol, src_ip, dst_port, rule_id):
    """Adds OS-level firewall rules to block IPs or Ports."""
    if action.lower() != 'deny':
        return
    
    rule_base_name = f"NetScanBlock_{rule_id}"
    
    def run_cmd(cmd):
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if result.returncode != 0:
            error_msg = result.stderr.strip() or result.stdout.strip()
            raise Exception(f"OS Firewall Error: {error_msg}. Make sure you run VS Code / terminal as Administrator!")

    if src_ip != 'any':
        run_cmd(f'netsh advfirewall firewall add rule name="{rule_base_name}_ip_in" dir=in action=block remoteip={src_ip}')
        run_cmd(f'netsh advfirewall firewall add rule name="{rule_base_name}_ip_out" dir=out action=block remoteip={src_ip}')
        os_firewall_rules.extend([f"{rule_base_name}_ip_in", f"{rule_base_name}_ip_out"])

    if dst_port != 'any':
        proto = protocol.upper() if protocol != 'any' else 'TCP'
        run_cmd(f'netsh advfirewall firewall add rule name="{rule_base_name}_port_in" dir=in action=block protocol={proto} localport={dst_port}')
        run_cmd(f'netsh advfirewall firewall add rule name="{rule_base_name}_port_out" dir=out action=block protocol={proto} remoteport={dst_port}')
        os_firewall_rules.extend([f"{rule_base_name}_port_in", f"{rule_base_name}_port_out"])

app = Flask(__name__)
CORS(app)  # Allow cross-origin requests from the frontend

# In-memory store for firewall rules (resets on server restart)
firewall_rules = []


# ── Serve Frontend ────────────────────────────────────────────────────────
import socket
def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

@app.route('/')
def index():
    return render_template('index.html', local_ip=get_local_ip())


# ── Port Scan Endpoint ────────────────────────────────────────────────────
@app.route('/api/scan', methods=['POST'])
def scan():
    """
    POST /api/scan
    Body: { "target": "192.168.1.1", "scan_type": "tcp", "ports": "1-1024" }
    Returns: { "results": [ { ip, port, protocol, state, service, product } ] }
    """
    data      = request.get_json()
    target    = data.get('target', '').strip()
    scan_type = data.get('scan_type', 'tcp')
    ports     = data.get('ports', '1-1024')

    if not target:
        return jsonify({'error': 'Target IP or hostname is required.'}), 400

    results = run_scan(target, scan_type, ports)

    # If scanner returned an error dict
    if isinstance(results, dict) and 'error' in results:
        return jsonify({'error': results['error']}), 500

    return jsonify({'results': results, 'count': len(results)})


# ── Firewall Rule Endpoints ───────────────────────────────────────────────
@app.route('/api/firewall/add', methods=['POST'])
def add_rule():
    """
    POST /api/firewall/add
    Body: { "priority": 1, "action": "deny", "protocol": "tcp",
            "src_ip": "any", "dst_port": "23" }
    """
    data = request.get_json()

    try:
        rule = FirewallRule(
            priority = data.get('priority', len(firewall_rules) + 1),
            action   = data.get('action',   'deny'),
            protocol = data.get('protocol', 'any'),
            src_ip   = data.get('src_ip',   'any'),
            dst_port = data.get('dst_port', 'any')
        )
        
        # Apply the rule at the OS level
        add_os_rule(rule.action, rule.protocol, rule.src_ip, rule.dst_port, id(rule))
        
        # Only add to in-memory list if OS rule succeeded
        firewall_rules.append(rule)
        
        return jsonify({
            'message'    : 'Rule added successfully.',
            'total_rules': len(firewall_rules),
            'rule'       : rule.to_dict()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/firewall/rules', methods=['GET'])
def list_rules():
    """GET /api/firewall/rules — returns all rules sorted by priority."""
    rules = sorted([r.to_dict() for r in firewall_rules], key=lambda x: x['priority'])
    return jsonify({'rules': rules, 'count': len(rules)})


@app.route('/api/firewall/clear', methods=['POST'])
def clear_rules():
    """POST /api/firewall/clear — removes all firewall rules."""
    firewall_rules.clear()
    cleanup_os_firewall_rules()
    return jsonify({'message': 'All firewall rules cleared.'})


@app.route('/api/firewall/simulate', methods=['POST'])
def simulate():
    """
    POST /api/firewall/simulate
    Body: { "src_ip": "192.168.1.5", "dst_port": "80", "protocol": "tcp" }
    Returns: { "action": "allow"|"deny", "rule": "...", "matched": bool }
    """
    packet = request.get_json()

    if not packet:
        return jsonify({'error': 'Packet data is required.'}), 400

    result = apply_rules(firewall_rules, packet)
    return jsonify(result)


# ── Run Server ────────────────────────────────────────────────────────────
if __name__ == '__main__':
    print("=" * 55)
    print("  Network Security Scanner & Firewall Visualizer")
    print("  Running at: http://127.0.0.1:5000")
    print("  Press Ctrl+C to stop")
    print("=" * 55)
    app.run(debug=True, port=5000)
