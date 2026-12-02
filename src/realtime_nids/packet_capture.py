import queue
import threading

try:
    from scapy.all import sniff
    from scapy.layers.inet import IP, TCP
    SCAPY_AVAILABLE = True
except ImportError:
    sniff = None
    IP = None
    TCP = None
    SCAPY_AVAILABLE = False


class PacketCapture:
    def __init__(self):
        self.packet_queue = queue.Queue()
        self.stop_capture = threading.Event()
        self.capture_thread = None

    def packet_callback(self, packet):
        if SCAPY_AVAILABLE and IP in packet and TCP in packet:
            self.packet_queue.put(packet)

    def start_capture(self, interface="eth0"):
        if not SCAPY_AVAILABLE:
            print("[WARN] Scapy is not available in current environment. Raw packet capture disabled.")
            return

        def capture_thread():
            sniff(iface=interface,
                  prn=self.packet_callback,
                  store=0,
                  stop_filter=lambda _: self.stop_capture.is_set())

        self.capture_thread = threading.Thread(target=capture_thread)
        self.capture_thread.start()

    def stop(self):
        self.stop_capture.set()
        if self.capture_thread:
            self.capture_thread.join()


if __name__ == "__main__":
    import time
    import os
    from dotenv import load_dotenv

    load_dotenv()
    interface = os.getenv("INTERFACE", "eth0")

    sniffer = PacketCapture()
    sniffer.start_capture(interface=interface)

    try:
        print("[*] Capturing packets for 10 seconds...")
        time.sleep(10)
    finally:
        print("[*] Stopping packet capture...")
        sniffer.stop()

    print(f"[*] Packets captured: {sniffer.packet_queue.qsize()}")
