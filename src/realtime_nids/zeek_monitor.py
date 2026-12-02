import os
import sys
import time
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.realtime_nids.detection_engine import DetectionEngine
from src.collector.zeek_tailer import ZeekLogTailer
from src.data.normalizer import FlowNormalizer

DEFAULT_LOG = os.getenv("ZEEK_LOG_PATH", "zeek_logs/conn.log")


def main():
    log_file = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_LOG
    print(f"[*] Starting real-time Zeek log monitor on: {log_file}")
    detector = DetectionEngine()

    tailer = ZeekLogTailer(log_file)
    count = 0

    try:
        for record in tailer.stream_records():
            try:
                features = FlowNormalizer.from_zeek_json(record).to_dict_features()
                features['tcp_flags'] = record.get('history', 0)
                threats = detector.detect_threats(features)

                if threats:
                    count += 1
                    print(f"[!] Threat #{count} Detected:")
                    for t in threats:
                        print(f"    -> {t}")
                    print("-" * 40)
            except Exception as e:
                print(f"[ERROR] Parsing flow: {e}")
    except KeyboardInterrupt:
        print("\n[*] Stopping Zeek log monitor.")
        tailer.stop()


if __name__ == '__main__':
    main()
