# SOC Log Analyzer – Server Edition

A Python-based security monitoring tool that analyzes authentication logs, detects suspicious login activity, and sends real-time security alerts through Telegram.

## Features

- Authentication log parsing and validation
- Failed login attempt tracking
- Brute-force detection (3 or more failed attempts within 60 seconds)
- Suspicious IP detection using a configurable threshold
- Real-time log monitoring (reads only new log entries)
- Telegram security alerts
- Alert cooldown to reduce repeated notifications
- Persistent monitoring state across restarts
- File rotation and truncation handling
- Security reports in TXT, CSV, and JSON formats

## Project Structure

```text
Soc-Log-Analyzer-server/
│
├── monitor.py
├── counter_analyzer.py
├── telegram_alert.py
├── config.example.json
├── login_logs.txt
├── .gitignore
│
└── security_report.txt
    security_report.csv
    security_report.json
```

## Requirements

- Python 3
- Telegram Bot (for Telegram notifications)

The project uses Python standard library modules.

## Setup

1. Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd Soc-Log-Analyzer-server
```

2. Create your local configuration file:

```bash
copy config.example.json config.json
```

3. Edit `config.json` and provide your own settings:

- `log_path`: Path to the authentication log file.
- `threshold`: Failed attempts threshold for suspicious IP detection.
- `cooldown_seconds`: Minimum time between successful alerts for the same IP.
- `bot_token`: Your Telegram Bot Token.
- `chat_id`: Your Telegram Chat ID.

**Security:** Never share or commit your real `config.json` or Telegram credentials.

## Usage

### Generate Security Reports

```bash
python counter_analyzer.py
```

Generates:

- `security_report.txt`
- `security_report.csv`
- `security_report.json`

### Start Real-Time Monitoring

```bash
python monitor.py
```

The monitoring process reads new log entries, detects suspicious activity, and sends Telegram alerts when configured conditions are met.

Press `Ctrl + C` to stop monitoring.

## Log Format

The analyzer expects authentication log entries in this format:

```text
YYYY-MM-DD HH:MM:SS user=USERNAME status=failed ip=IP_ADDRESS
```

Example:

```text
2026-11-30 10:00:00 user=admin status=failed ip=192.168.1.77
```

## Detection Rules

| Detection | Condition |
|---|---|
| Brute Force | 3 or more failed attempts within 60 seconds |
| Suspicious IP | Failed attempts reach the configured threshold |
| Invalid Log | Log entry does not match the expected format or validation rules |

## Security Notes

- Keep `config.json` private.
- Do not publish Telegram Bot Tokens.
- `state.json` stores local monitoring state and is excluded from version control.
- Use only logs and systems you are authorized to monitor.

## Author

Created as a hands-on cybersecurity and SOC automation portfolio project.