from collections import defaultdict

try:
    from scapy.layers.inet import IP, TCP
    SCAPY_AVAILABLE = True
except ImportError:
    IP = None
    TCP = None
    SCAPY_AVAILABLE = False


class TrafficAnalyzer:
    def __init__(self):
        self.connections = defaultdict(list)
        self.flow_stats = defaultdict(lambda: {
            'packet_count': 0,
            'fwd_packets': 0,
            'bwd_packets': 0,
            'fwd_bytes': 0,
            'bwd_bytes': 0,
            'byte_count': 0,
            'start_time': None,
            'last_time': None
        })

    def analyze_packet(self, packet):
        if not SCAPY_AVAILABLE:
            return None

        if IP in packet and TCP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            port_src = packet[TCP].sport
            port_dst = packet[TCP].dport

            flow_key = (ip_src, ip_dst, port_src, port_dst)

            # Update Flow Statistics
            stats = self.flow_stats[flow_key]
            stats['packet_count'] += 1
            stats['fwd_packets'] += 1
            stats['fwd_bytes'] += len(packet)
            stats['byte_count'] += len(packet)
            current_time = packet.time

            if not stats['start_time']:
                stats['start_time'] = current_time

            stats['last_time'] = current_time

            return self.extract_features(packet, stats)

        return None

    @staticmethod
    def extract_features(packet, stats):
        duration = float(stats['last_time'] - stats['start_time'])
        duration = duration if duration > 0 else 1e-6

        total_bytes = stats['byte_count']
        fwd_bytes = stats['fwd_bytes']
        bwd_bytes = stats['bwd_bytes']
        total_pkts = stats['packet_count']
        fwd_pkts = stats['fwd_packets']
        bwd_pkts = stats['bwd_packets']

        return {
            # Original legacy keys
            'packet_size': len(packet),
            'flow_duration': duration,
            'packet_rate': total_pkts / duration,
            'byte_rate': total_bytes / duration,
            'tcp_flags': packet[TCP].flags if TCP in packet else 0,
            'window_size': packet[TCP].window if TCP in packet else 0,

            # Standard 10 features for ML model compatibility
            'fwd_bytes': fwd_bytes,
            'bwd_bytes': bwd_bytes,
            'flow_bytes': total_bytes,
            'flow_byte_rate': total_bytes / duration,
            'flow_packet_rate': total_pkts / duration,
            'pkt_size_avg': total_bytes / max(total_pkts, 1),
            'down_up_ratio': bwd_bytes / max(fwd_bytes, 1.0),
            'fwd_pkt_rate': fwd_pkts / duration,
            'bwd_pkt_rate': bwd_pkts / duration
        }
