
from collections import Counter, defaultdict 
from datetime import datetime, timedelta 
import ipaddress 
import csv  
import json 
import re 

def parse_new_line(line):
    try:
        parts = line.split()
        if (
            len(parts) != 5
            or not parts[2].startswith("user=")
            or not parts[3].startswith("status=")
            or not parts[4].startswith("ip=")
        ):
            return None

        timestamp = f"{parts[0]} {parts[1]}"
        log_time = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")

        username = parts[2].split("=", 1)[1]
        status = parts[3].split("=", 1)[1]
        ip = parts[4].split("=", 1)[1]

        if not username.strip() or not status.strip() or not ip.strip():
            return None

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username):
            return None

        if status not in ("failed", "success"):
            return None

        ipaddress.ip_address(ip)

        return {
            "time": log_time,
            "username": username,
            "status": status,
            "ip": ip,
        }

    except (IndexError, ValueError):
        return None
def parse_logs():
    stats = defaultdict(lambda: {"failed": 0, "success": 0})
    usernames = []
    ip_addresses = []
    failed_ips = []
    invalid_logs = 0
    failed_ip_timestamps = defaultdict(list)

    try:
        with open("login_logs.txt", "r") as file:
            for line in file:
                try:
                    parts = line.split()
                    if (len(parts) != 5
                            or not parts[2].startswith("user=")
                            or not parts[3].startswith("status=")
                            or not parts[4].startswith("ip=")):
                        raise ValueError("Invalid log format")

                    timestamp = f"{parts[0]} {parts[1]}"
                    log_time = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")

                    username = parts[2].split("=", 1)[1]
                    status = parts[3].split("=", 1)[1]
                    ip = parts[4].split("=", 1)[1]

                    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username):
                        raise ValueError("Invalid username")

                    if not username.strip() or not status.strip() or not ip.strip():
                        raise ValueError("Empty field detected")

                    if status not in ("failed", "success"):
                        raise ValueError("Invalid status")

                    ipaddress.ip_address(ip)

                    # Update data only after validation
                    usernames.append(username)
                    stats[username][status] += 1
                    ip_addresses.append(ip)

                    if status == "failed":
                        failed_ips.append(ip)
                        failed_ip_timestamps[ip].append(log_time)

                except (IndexError, ValueError):
                    print("Invalid log entry:", line.strip())
                    invalid_logs += 1
    except FileNotFoundError:
        print("Error: log file not found")
        return None 
    except PermissionError:
        print("Error: Permission denied")
        return None 
    except OSError as error:
        print(f"File error: {error}")
        return None 


    return stats, usernames, ip_addresses, failed_ips, invalid_logs, failed_ip_timestamps
 
def analyze_logs( usernames, ip_addresses, failed_ips, failed_ip_timestamps ): 

    ip_counts = Counter(ip_addresses) 
    # print(ip_counts) 
    user_counts = Counter(usernames)    
    # print(user_counts) 
    failed_ip_counts = Counter(failed_ips)
    brute_force_ips = [] 
    for ip, times in failed_ip_timestamps.items():
        times.sort()

        left = 0

        for right in range(len(times)):
            while times[right] - times[left] > timedelta(seconds=60):
                left += 1

            if right - left + 1 >= 3:
                brute_force_ips.append(ip)
                break
    # print(failed_ip_counts) 
    return ip_counts, user_counts, failed_ip_counts, brute_force_ips
def generate_reports(stats, failed_ip_counts, brute_force_ips, invalid_logs ):
    ip_report = [] 
    try:   
        with open("security_report.txt", "w") as file:

        
            file.write("SOC Security Report\n")
            file.write(f"Total Invalid logs: {invalid_logs}\n")
            file.write("Ip Address Statistics:\n") 
            for ip, count in failed_ip_counts.items():
                if count >= 5:
                    file.write(f"ALERT: Suspicious IP detected: {ip} with {count} failed attempts\n")
            for ip in brute_force_ips :
                file.write(f"BRUTE FORCE DETECTED: {ip}\n")           
        
            for ip, count in failed_ip_counts.items():  
                file.write(f"{ip}: {count} attempts\n") 

            for username, data in stats.items():
                file.write(f"{username}: {data['failed']} failed logins\n")

                if data["failed"] >= 3:
                    file.write(f"ALERT: Suspicious login activity for {username}\n")

                if data["failed"] >= 1 and data["success"] >= 1:
                    file.write(f"WARNING: Mixed login activity for {username}\n")
                
        with open("security_report.csv", "w", newline="") as file:
            write = csv.writer(file)  
            write.writerow(["IP Address", "failed attempts", "Status"])  
    
            for ip, count in failed_ip_counts.items():
                if count >= 5:
                    status = "Suspicious" 
                else: 
                    status = "Normal" 

                write.writerow([ip, count, status])   
                ip_report.append({"ip": ip,
                                  "failed_attempts":count,
                                  "status" : status
        })    
       
        with open("security_report.json", "w") as file: 
            json.dump(ip_report, file, indent=4) 
    except PermissionError:
        print("Error: permission denied while writing reports") 
    except OSError as error:
        print(f"Report file error: {error}")              

def main(): 
    result = parse_logs() 

    if result is None : 
        return 
    stats, usernames, ip_addresses, failed_ips, invalid_logs, failed_ip_timestamps = result 

    ip_counts, user_counts, failed_ip_counts, brute_force_ips = analyze_logs(
        usernames, ip_addresses, failed_ips, failed_ip_timestamps 
    )    
    generate_reports(stats, failed_ip_counts, brute_force_ips, invalid_logs)
if __name__ == "__main__" :
    main()     
