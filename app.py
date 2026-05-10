from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from scanner import run_scan
from firewall import FirewallRule, apply_rules

app = Flask(__name__)
CORS(app)  # Allow cross-origin requests from the frontend

# In-memory store for firewall rules (resets on server restart)
firewall_rules = []


# ── Serve Frontend ────────────────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')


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
