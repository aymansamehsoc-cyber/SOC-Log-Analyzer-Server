
import urllib.request
import urllib.parse
import urllib.error
import json


def send_telegram_alert(bot_token, chat_id, message):

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    data = {
        "chat_id": chat_id, 
        "text": message
    }

    encoded_data = urllib.parse.urlencode(data).encode("utf-8")

    request = urllib.request.Request(url, data=encoded_data)

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read().decode("utf-8"))

        if result.get("ok") is True:
            print("Telegram alert sent successfully!")
            return True

        print("Telegram rejected the alert.")   
        return False

    except urllib.error.HTTPError as error:
        print(f"Telegram API error (HTTP {error.code}).")
   
    except urllib.error.URLError as error:
        print("Telegram connection error:", error.reason)

    except TimeoutError:
        print("Telegram request timed out.")

    except (json.JSONDecodeError, UnicodeDecodeError):
        print("Invalid response from Telegram.")

    except OSError as error:
        print("Telegram network error:", error)

    return False
