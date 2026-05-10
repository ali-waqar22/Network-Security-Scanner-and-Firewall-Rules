import nmap


def run_scan(target, scan_type='tcp', port_range='1-1024'):
    """
    Run an Nmap scan on the target IP or hostname.

    Args:
        target     (str): IP address or hostname to scan
        scan_type  (str): 'tcp' | 'udp' | 'syn'
        port_range (str): port range, e.g. '1-1024' or '22,80,443'

    Returns:
        list of dicts with keys: ip, port, protocol, state, service, product
        OR dict with key 'error' if something went wrong
    """
    # Explicitly check default Windows installation paths for nmap.exe if it's missing from PATH
    nm = nmap.PortScanner(nmap_search_path=(
        'nmap', 
        r'C:\Program Files (x86)\Nmap\nmap.exe', 
        r'C:\Program Files\Nmap\nmap.exe',
        '/usr/bin/nmap', 
        '/usr/local/bin/nmap', 
        '/sw/bin/nmap', 
        '/opt/local/bin/nmap'
    ))

    # Build nmap arguments based on scan type
    if scan_type == 'tcp':
        args = '-sT'          # Full TCP Connect scan (no root needed)
    elif scan_type == 'udp':
        args = '-sU'          # UDP scan (requires root/admin)
    elif scan_type == 'syn':
        args = '-sS'          # TCP SYN stealth scan (requires root/admin)
    else:
        args = '-sT'          # Default fallback

    try:
        nm.scan(hosts=target, ports=port_range, arguments=args)
    except nmap.PortScannerError as e:
        return {'error': str(e)}
    except Exception as e:
        return {'error': f'Unexpected error during scan: {str(e)}'}

    results = []

    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            for port in sorted(ports):
                port_info = nm[host][proto][port]
                state   = port_info['state']
                service = port_info['name']
                product = port_info.get('product', '')
                version = port_info.get('version', '')

                results.append({
                    'ip'      : host,
                    'port'    : port,
                    'protocol': proto.upper(),
                    'state'   : state,
                    'service' : service if service else 'unknown',
                    'product' : f'{product} {version}'.strip() or '-'
                })

    return results
