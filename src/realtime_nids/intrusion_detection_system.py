import os
import sys
import queue
from pathlib import Path
from dotenv import load_dotenv
from sklearn.exceptions import NotFittedError

# Ensure parent directory is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

try:
    from scapy.layers.inet import IP, TCP
    SCAPY_AVAILABLE = True
except ImportError:
    IP = None
    TCP = None
    SCAPY_AVAILABLE = False

try:
    from src.realtime_nids.packet_capture import PacketCapture
    from src.realtime_nids.traffic_analyzer import TrafficAnalyzer
    from src.realtime_nids.detection_engine import DetectionEngine
    from src.realtime_nids.alert_system import AlertSystem
except ImportError:
    from packet_capture import PacketCapture
    from traffic_analyzer import TrafficAnalyzer
    from detection_engine import DetectionEngine
    from alert_system import AlertSystem


class IntrusionDetectionSystem:
    def __init__(self, interface="eth0"):
        self.packet_capture = PacketCapture()
        self.traffic_analyzer = TrafficAnalyzer()
        self.detection_engine = DetectionEngine()
        self.alert_system = AlertSystem()

        load_dotenv()
        self.interface = os.getenv("INTERFACE", interface)

    def start(self):
        if not SCAPY_AVAILABLE:
            print("[WARN] Scapy is not available. Raw packet sniffing cannot proceed.")
            print("[INFO] Use Zeek monitoring or the modern AI-IDS pipeline: 'uvicorn src.api.main:app'")
            return

        print(f"[*] Starting capture on Interface {self.interface}")
        self.packet_capture.start_capture(self.interface)

        print("[*] Entering detection loop...")
        while True:
            try:
                packet = self.packet_capture.packet_queue.get(timeout=1)
                features = self.traffic_analyzer.analyze_packet(packet)

                if features:
                    threats = self.detection_engine.detect_threats(features)

                    for threat in threats:
                        packet_info = {
                            'source_ip': packet[IP].src if IP in packet else 'unknown',
                            'destination_ip': packet[IP].dst if IP in packet else 'unknown',
                            'source_port': packet[TCP].sport if TCP in packet else 0,
                            'destination_port': packet[TCP].dport if TCP in packet else 0
                        }
                        self.alert_system.generate_alert(threat, packet_info)
            except queue.Empty:
                pass
            except NotFittedError:
                print("[!!!] The IsolationTree Model is NOT fitted! Please fit it first!")
                print("Stopping IDS...")
                self.packet_capture.stop()
                break
            except (TypeError, KeyboardInterrupt):
                print("Stopping IDS...")
                self.packet_capture.stop()
                break


if __name__ == "__main__":
    ids = IntrusionDetectionSystem()
    ids.start()
