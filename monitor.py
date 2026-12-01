
import json
import time
import os

from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta
from counter_analyzer import parse_new_line
from telegram_alert import send_telegram_alert


# 1. Define project paths
BASE_DIR = Path(__file__).resolve().parent

CONFIG_PATH = BASE_DIR / "config.json"
STATE_PATH = BASE_DIR / "state.json"


# 2. Save state safely
def save_state(state):
    temp_path = STATE_PATH.with_name("state.json.tmp")

    with open(temp_path, "w", encoding="utf-8") as state_file:
        json.dump(state, state_file, indent=4)
        state_file.flush()
        os.fsync(state_file.fileno())

    os.replace(temp_path, STATE_PATH)


# 3. Load configuration
with open(CONFIG_PATH, "r", encoding="utf-8") as file:
    config = json.load(file)

required_keys = [
    "log_path",
    "threshold",
    "cooldown_seconds",
    "bot_token",
    "chat_id"
]

for key in required_keys:
    if key not in config:
        raise ValueError(f"Missing configuration key: {key}")

if not isinstance(config["threshold"], int) or config["threshold"] < 1:
    raise ValueError("threshold must be a positive integer")

if not isinstance(config["cooldown_seconds"], (int, float)) or config["cooldown_seconds"] < 0:
    raise ValueError("cooldown_seconds must be a non-negative number")


# 4. Resolve log file path
log_path = Path(config["log_path"])

if not log_path.is_absolute():
    log_path = BASE_DIR / log_path

config["log_path"] = str(log_path)

print(f"Monitoring: {log_path}")


# 5. Load saved state
with open(STATE_PATH, "r", encoding="utf-8") as file:
    state = json.load(file)

if not isinstance(state.get("file_offset"), int) or state["file_offset"] < 0:
    raise ValueError("Invalid file_offset in state.json")

print(f"Saved offset: {state['file_offset']}")
# Restore alert tracking data
state.setdefault("failed_ip_counts", {})
state.setdefault("failed_ip_timestamps", {})
state.setdefault("last_alert_times", {})
state.setdefault("reported_suspicious_ips", [])


# 6. Runtime tracking
failed_ip_timestamps = defaultdict(
    list,
    {
        ip: [
            datetime.fromisoformat(timestamp)
            for timestamp in timestamps
        ]
        for ip, timestamps in state["failed_ip_timestamps"].items()
    }
)

failed_ip_counts = defaultdict(int, state["failed_ip_counts"])

last_alert_times = defaultdict(float, state["last_alert_times"])

reported_suspicious_ips = set(state["reported_suspicious_ips"])

# 7. Get file identity
def save_tracking_state():
    state["failed_ip_counts"] = dict(failed_ip_counts)

    state["failed_ip_timestamps"] = {
        ip: [timestamp.isoformat() for timestamp in timestamps]
        for ip, timestamps in failed_ip_timestamps.items()
    }

    state["last_alert_times"] = dict(last_alert_times)

    state["reported_suspicious_ips"] = list(reported_suspicious_ips)
def get_file_id(file_stat):
    return [
        file_stat.st_dev,
        file_stat.st_ino
    ]


# 8. Open log file and initialize monitoring
with open(config["log_path"], "rb") as file:

    current_stat = os.stat(config["log_path"])
    current_file_id = get_file_id(current_stat)

    saved_file_id = state.get("file_id")

    # Detect replacement or truncation before startup
    file_changed = (
        saved_file_id is not None
        and saved_file_id != current_file_id
    )

    file_truncated = current_stat.st_size < state["file_offset"]

    if file_changed or file_truncated:

        state["file_offset"] = 0

        failed_ip_timestamps.clear()
        failed_ip_counts.clear()
        # last_alert_times.clear()
        reported_suspicious_ips.clear()

    state["file_id"] = current_file_id

    file.seek(state["file_offset"])

    save_tracking_state()
    save_state(state)

    print("Monitoring started...")



    # 9. Continuous monitoring
    while True:

        try:
            path_stat = os.stat(config["log_path"])
            path_file_id = get_file_id(path_stat)

            # Detect log rotation / file replacement
            if path_file_id != current_file_id:

                file.close()

                file = open(config["log_path"], "rb")

                current_file_id = path_file_id

                state["file_offset"] = 0
                state["file_id"] = current_file_id

                failed_ip_timestamps.clear()
                failed_ip_counts.clear()
                # last_alert_times.clear()
                reported_suspicious_ips.clear()

                save_tracking_state()
                save_state(state)
                print("LOG ROTATION DETECTED!")
                print("Switched to new log file.")

                continue

            # Detect truncation while monitoring
            if path_stat.st_size < state["file_offset"]:

                state["file_offset"] = 0
                file.seek(0)

                failed_ip_timestamps.clear()
                failed_ip_counts.clear()
                # last_alert_times.clear()
                reported_suspicious_ips.clear()

                save_tracking_state()
                save_state(state)

                print("LOG FILE TRUNCATED!")
            # Read next log entry
            line_start = file.tell()
            line = file.readline()

            if not line:
                time.sleep(1)
                continue

            # Wait until the log entry is complete
            if not line.endswith(b"\n"):
                file.seek(line_start)
                time.sleep(1)
                continue

            text_line = line.decode(
                "utf-8",
                errors="replace"
            ).strip()

            # Skip empty lines
            if not text_line:
                state["file_offset"] = file.tell()

                save_tracking_state()
                save_state(state)
                continue

            # 10. Parse log entry
            result = parse_new_line(text_line)

            if not result:
                print(f"Invalid log entry: {text_line}")

            else:

                if result["status"] == "failed":

                    ip = result["ip"]
                    log_time = result["time"]

                    failed_ip_counts[ip] += 1

                    # Suspicious IP detection
                    if (
                        failed_ip_counts[ip] >= config["threshold"]
                        and ip not in reported_suspicious_ips
                    ):

                        print(f"SUSPICIOUS IP DETECTED: {ip}")

                        reported_suspicious_ips.add(ip)

                    # Brute Force detection
                    failed_ip_timestamps[ip].append(log_time)

                    failed_ip_timestamps[ip] = [
                        timestamp
                        for timestamp in failed_ip_timestamps[ip]
                        if log_time - timestamp <= timedelta(seconds=60)
                    ]

                    if len(failed_ip_timestamps[ip]) >= 3:

                        current_time = time.time()

                        if (
                            current_time - last_alert_times[ip]
                            >= config["cooldown_seconds"]
                        ):

                            message = (
                                f"BRUTE FORCE DETECTED!\n"
                                f"IP: {ip}\n"
                                f"Failed attempts: {len(failed_ip_timestamps[ip])}\n"
                                f"Time: {log_time}"
                            )

                            print(message)

                            sent = send_telegram_alert(
                                config["bot_token"],
                                config["chat_id"],
                                message
                            )
                            if sent:
                                last_alert_times[ip] = current_time
                            else:
                                print(f"Telegram alert failed for {ip}; will retry when cooldown allows.")
            # 11. Save latest position
            state["file_offset"] = file.tell()

            save_tracking_state()
            save_state(state)

        except OSError as error:
            print(f"File monitoring error: {error}")
            time.sleep(2)    