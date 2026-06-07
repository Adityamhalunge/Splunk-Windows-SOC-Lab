# ==================================================
# Windows Security Monitoring - Splunk SPL Queries
# Author: Your Name
# Purpose: SOC Analyst L1 Practice
# ==================================================


# 1. View All Windows Security Events

index=* sourcetype="WinEventLog:Security"


# --------------------------------------------------


# 2. Successful Login Detection
# Event ID 4624

index=* EventCode=4624

Purpose:
Detect successful user authentication events.


# --------------------------------------------------


# 3. Failed Login Detection
# Event ID 4625

index=* EventCode=4625

Purpose:
Identify failed login attempts.


# --------------------------------------------------


# 4. Multiple Failed Login Attempts (Possible Brute Force)

index=* EventCode=4625
| stats count by Account_Name, src_ip
| where count>=5

Purpose:
Detect repeated authentication failures.


# --------------------------------------------------


# 5. Successful Login After Failed Attempts

index=* (EventCode=4625 OR EventCode=4624)
| stats 
count(eval(EventCode=4625)) as Failed_Attempts
count(eval(EventCode=4624)) as Successful_Login
by Account_Name
| where Failed_Attempts>0 AND Successful_Login>0

Purpose:
Identify possible password guessing followed by success.


# --------------------------------------------------


# 6. Top Failed Login Users

index=* EventCode=4625
| top Account_Name limit=10

Purpose:
Find accounts with most failed authentications.


# --------------------------------------------------


# 7. Login Activity Timeline

index=* EventCode=4624
| timechart count

Purpose:
Monitor authentication trends over time.


# --------------------------------------------------


# 8. User Login Count

index=* EventCode=4624
| stats count by Account_Name

Purpose:
Identify active users.


# --------------------------------------------------


# 9. Logon Type Analysis

index=* EventCode=4624
| stats count by Logon_Type

Logon Types:

2  = Interactive Login
3  = Network Login
7  = Unlock
10 = Remote Desktop


# --------------------------------------------------


# 10. RDP Login Detection
# Logon Type 10

index=* EventCode=4624 Logon_Type=10

Purpose:
Detect Remote Desktop sessions.


# --------------------------------------------------


# 11. New User Account Created
# Event ID 4720

index=* EventCode=4720

Purpose:
Monitor account creation activity.


# --------------------------------------------------


# 12. User Account Deleted
# Event ID 4726

index=* EventCode=4726

Purpose:
Detect removed user accounts.


# --------------------------------------------------


# 13. Password Changed Events
# Event ID 4723 / 4724

index=* (EventCode=4723 OR EventCode=4724)

Purpose:
Monitor password modification activity.


# --------------------------------------------------


# 14. User Added To Group
# Event ID 4728

index=* EventCode=4728

Purpose:
Detect privilege changes.


# --------------------------------------------------


# 15. Administrator Login Detection

index=* EventCode=4624 Account_Name="Administrator"

Purpose:
Monitor privileged account activity.


# --------------------------------------------------


# 16. Windows System Shutdown
# Event ID 1074

index=* EventCode=1074

Purpose:
Track system shutdown/restart events.


# --------------------------------------------------


# 17. Clear Security Logs Detection
# Event ID 1102

index=* EventCode=1102

Purpose:
Detect possible attacker log cleaning.


# --------------------------------------------------


# 18. Top Source IP Failed Logins

index=* EventCode=4625
| stats count by src_ip
| sort -count


# --------------------------------------------------


# 19. Rare User Login Detection

index=* EventCode=4624
| rare Account_Name


# --------------------------------------------------


# 20. Daily Security Event Summary

index=* sourcetype="WinEventLog:Security"
| stats count by EventCode

