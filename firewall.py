class FirewallRule:
    """Represents a single firewall allow/deny rule."""

    def __init__(self, priority, action, protocol, src_ip, dst_port):
        """
        Args:
            priority (int): Lower number = higher priority (1 is highest)
            action   (str): 'allow' or 'deny'
            protocol (str): 'tcp', 'udp', or 'any'
            src_ip   (str): source IP address, e.g. '192.168.1.5' or 'any'
            dst_port (str): destination port,  e.g. '80' or 'any'
        """
        self.priority = int(priority)
        self.action   = action.lower()
        self.protocol = protocol.lower()
        self.src_ip   = src_ip.strip()
        self.dst_port = str(dst_port).strip()

    def matches(self, packet):
        """
        Check if this rule applies to a given packet.

        Args:
            packet (dict): { 'src_ip': str, 'dst_port': str, 'protocol': str }

        Returns:
            bool: True if rule matches the packet
        """
        proto_match = (self.protocol == 'any' or
                       self.protocol == packet.get('protocol', '').lower())

        ip_match    = (self.src_ip   == 'any' or
                       self.src_ip   == packet.get('src_ip', ''))

        port_match  = (self.dst_port == 'any' or
                       self.dst_port == str(packet.get('dst_port', '')))

        return proto_match and ip_match and port_match

    def to_dict(self):
        return {
            'priority': self.priority,
            'action'  : self.action,
            'protocol': self.protocol,
            'src_ip'  : self.src_ip,
            'dst_port': self.dst_port,
        }


def apply_rules(rules, packet):
    """
    Apply a list of FirewallRule objects to a packet in priority order.
    The first matching rule wins (first-match policy).

    Args:
        rules  (list[FirewallRule]): list of rules
        packet (dict): { 'src_ip': str, 'dst_port': str, 'protocol': str }

    Returns:
        dict: {
            'action' : 'allow' | 'deny',
            'rule'   : human-readable description of the matched rule,
            'matched': True if a rule matched, False if default policy used
        }
    """
    # Sort by priority (ascending — lower number = checked first)
    sorted_rules = sorted(rules, key=lambda r: r.priority)

    for rule in sorted_rules:
        if rule.matches(packet):
            return {
                'action' : rule.action,
                'rule'   : (f'Rule #{rule.priority}: {rule.action.upper()} '
                            f'{rule.protocol.upper()} from {rule.src_ip} '
                            f'to port {rule.dst_port}'),
                'matched': True
            }

    # Default policy: ALLOW (change to 'deny' for a default-deny firewall)
    return {
        'action' : 'allow',
        'rule'   : 'No rule matched — Default policy: ALLOW',
        'matched': False
    }
