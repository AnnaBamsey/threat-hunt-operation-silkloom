# Threat Hunt: Operation SILKLOOM

**Flowise AI platform takeover, credential theft, lateral movement and cloud storage theft**

| | |
|---|---|
| **Program** | Log(N) Pacific Cyber Range, live community threat hunt (simulated environment) |
| **Organisation (fictional)** | Larkfield Consulting |
| **Hunt window** | 22 Oct 2026 21:00 to 23 Oct 2026 04:00 UTC (telemetry 18 to 25 Oct) |
| **Platform** | Microsoft Defender Advanced Hunting / Microsoft Sentinel (KQL), workspace LAW-HuntPractice |
| **Telemetry** | Sysmon for Linux, syslog and nginx, PostgreSQL, Flowise, Azure Storage logs, Azure Activity logs, Sentinel and Defender alerts |
| **Result** | 2825 / 2825 points, 31 of 31 flags, completed on time, no hints used, 2nd to finish |

![Hunt complete](00-hunt-complete.png)

## Summary

An attacker took over a Flowise account on lk-flow01 by abusing the password reset flow (CVE-2025-58434), then used the Custom MCP node to run code on the server (CVE-2025-59528) and opened a reverse shell. From there they read Flowise's environment and credential store, abused a sudo rule for `node` to run scripts as root, planted their own SSH key and a cron job for persistence, and installed a C2 implant that beaconed out every 30 seconds.

Using credentials taken from Flowise, they exported the `client_projects` table from the PostgreSQL server, moved to lk-pg01 as `deploy` through an existing SSH trust, and ran implants there that reached the operator through a pivot on lk-flow01. Finally, they read the storage account key from a file on lk-flow01 and downloaded 55 documents from the `client-documents` container in the caldermoordocs storage account. Before leaving lk-pg01 they wiped `deploy`'s shell history.

The evidence points to a human operator at a keyboard (a bracketed paste artefact, typos, retries and long pauses), not an autonomous AI agent. The AI platform was the **target**, not the attacker's tool.

All times in this report are **UTC**.

## Environment

| Host | Address | Role |
|---|---|---|
| lk-flow01 | 10.8.0.10 | Flowise 3.0.4 AI agent builder behind nginx, Ubuntu 22.04 |
| lk-pg01 | 10.8.0.20 | PostgreSQL 16 with the `flowise` and `larkfield_clients` databases |
| caldermoordocs | Azure Storage | Blob storage account with the `client-documents` container |
| lk-ops01 | 10.8.0.30 | Ops host, not onboarded to the SIEM |

**Main tables used:** `LarkfieldSysmonProcess_CL`, `LarkfieldSysmonNetwork_CL`, `LarkfieldSysmonFile_CL`, `LarkfieldSyslog_CL`, `LarkfieldStorageBlob_CL`, `LarkfieldAzureActivity_CL`, `LarkfieldSecurityAlert_CL`.

**Data quirks I had to work around:**
* Defender shows times in my local time zone, so I used `OriginalTime` and converted everything to UTC.
* The collector drops the `;` character, so command lines appear without separators.
* Sysmon for Linux only logs a file creation (EventID 11) when the file is new. Appends and truncations are invisible.
* Some network rows write 10.8.0.10 as `0:0:0:0:0:ffff:a08:a`.

## Attack Timeline

| Time (UTC) | Host | Event |
|---|---|---|
| 22 Oct 21:17 | both | it.admin runs Azure Run Command health checks (benign, explains early alerts) |
| 22 Oct 22:33:10 | lk-flow01 | 45.207.216.55 abuses forgot-password and reset-password (201) and takes over a Flowise account |
| 22 Oct 22:52:39 | lk-flow01 | POST to `/api/v1/node-load-method/customMCP`, Flowise (PID 513067) starts a reverse shell to 193.29.13.179:9001 |
| 22 Oct 22:52:44 | lk-flow01 | Shell upgraded with an encoded Python PTY agent that runs `/usr/bin/bash -i` |
| 22 Oct 22:58:03 | lk-flow01 | `cat /proc/513067/environ` grepped for database, secret, pass, key, port |
| 22 Oct 23:02:06 | lk-pg01 | First `app_reader` login attempts fail |
| 22 Oct 23:04:10 | lk-flow01 | `sudo -l` shows lkadmin may run `node` as root |
| 22 Oct 23:06:48 | lk-flow01 | `sudo node /tmp/decrypt.js` runs the attacker's script as root |
| 22 Oct 23:09:08 | lk-pg01 | Script reads the Flowise credential store: `SELECT name, "encryptedData" FROM credential` |
| 23 Oct 01:19:26 | lk-flow01 | it.admin restarts Flowise (new PID 520173), killing the first shell |
| 23 Oct 01:20:55 | lk-flow01 | Second exploitation, same command, same listener 193.29.13.179:9001 |
| 23 Oct 01:23:57 | lk-flow01 | SSH login as lkadmin from 45.207.216.55 with the attacker's own key |
| 23 Oct 01:24:37 | lk-pg01 | First successful `app_reader` login, database recon starts |
| 23 Oct 01:26:55 | lk-flow01 | `/tmp/flowise-healthcheck` implant uploaded over SFTP |
| 23 Oct 01:33:46 | lk-pg01 | `COPY client_projects TO STDOUT WITH CSV HEADER` saved to `/tmp/.pg_cache.csv` |
| 23 Oct 01:35:46 | lk-pg01 | SSH to lk-pg01 as `deploy` with the existing `lkadmin@lk-flow01` key |
| 23 Oct 01:53:31 | lk-pg01 | Implant `/tmp/.pg-maintenance` starts running |
| 23 Oct 01:56:20 | lk-flow01 | Root reads `/opt/larkfield/caldermoor.env` (storage credential) |
| 23 Oct 01:57:42 | Azure Storage | First ListBlobs with the account key from 45.207.216.55 |
| 23 Oct 01:58:20 to 01:58:25 | Azure Storage | 55 blobs downloaded from `client-documents` |
| 23 Oct 02:11:54 | lk-flow01 | Cron persistence installed for lkadmin (`crontab -l`, `crontab -`) |
| 23 Oct 02:12:04 | lk-flow01 | Implant PID 522978 starts beaconing to 193.29.13.179:4443 about every 30 seconds |
| 23 Oct 02:19:51 | lk-pg01 | Bracketed paste artefact while starting PGWORKER2 (human operator) |
| 23 Oct 02:25:46 | lk-pg01 | `.pg-maintenance` connects to the pivot at 10.8.0.10:1234 |
| 23 Oct 02:30:24 | lk-pg01 | `/home/deploy/.bash_history` wiped |
| 25 Oct 01:54 to 01:56 | lk-pg01 | Responders remove the trusted key from `deploy` and delete the implants |
| 25 Oct 02:49:20 | lk-flow01 | After a reboot, cron restarts `/tmp/flowise-healthcheck` as lkadmin |

## Findings by Section

### Section 1: Alert Triage

![Section 1](01-triage.png)

**Q1. Pre-incident alerts: which identity started the admin sessions at 21:17?**
Answer: `it.admin@larkfield.local`
I searched every Larkfield table around 21:17 for anything that looked like a user principal name. Only `LarkfieldAzureActivity_CL` had a real identity, and it showed Run Command on both hosts. These alerts were planned administration, not the attacker.

```kql
union withsource=SourceTable Larkfield*
| where OriginalTime between (datetime(2026-10-22 21:10) .. datetime(2026-10-22 21:20))
| extend UPN = extract(@"([\w.\-]+@[\w.\-]+\.\w+)", 1, tostring(pack_all()))
| where isnotempty(UPN)
| summarize Events = count(), First = min(OriginalTime) by SourceTable, UPN
```

**Q2. Log deletion verdict (PW-LARK-0009)**
Answer: `benign positive, /usr/lib/sysstat/sa2`
The alert time ends in :24, which is when the rule ran, so I looked in the hour before it. At 00:07:04 Ubuntu's sysstat job `/usr/lib/sysstat/sa2 -A` removed the old log `/var/log/sysstat/sa14`. The rule fired correctly on a real deletion, but it was normal maintenance.

```kql
LarkfieldSysmonProcess_CL
| where OriginalTime between (datetime(2026-10-23 00:06:55) .. datetime(2026-10-23 00:07:10))
| where Computer has "lk-pg01" and EventID == 1
| project OriginalTime, User, ParentImage, Image, CommandLine
| order by OriginalTime asc
```

**Q3. SSH key alert (PW-LARK-0006): which program wrote into .ssh at 02:14:01?**
Answer: `/usr/bin/ssh`
The file event shows ssh writing `/home/deploy/.ssh/known_hosts`, not authorized_keys. It happened when deploy pulled PGWORKER from lk-flow01 with scp. The alert overstated what happened, but the activity around it was malicious.

```kql
LarkfieldSysmonFile_CL
| where OriginalTime between (datetime(2026-10-23 02:13:50) .. datetime(2026-10-23 02:14:10))
| where Computer has "lk-pg01" and TargetFilename has ".ssh"
| project OriginalTime, EventID, Image, User, TargetFilename
```

### Section 2: Initial Access

![Section 2](02-initial-access.png)

**Q1. Which external address actually took over an account?**
Answer: `45.207.216.55`
I split every nginx line for the password reset and CustomMCP routes into IP, method, path and status. Ten external addresses only got 401, 499 or 500. Only 45.207.216.55 got 201 from both forgot-password and reset-password.

```kql
LarkfieldSyslog_CL
| where Computer has "lk-flow01" and SyslogMessage startswith "nginx:"
| where SyslogMessage has_any ("password", "reset", "customMCP")
| extend IP = extract(@"nginx: (\S+)", 1, SyslogMessage)
| extend Method = extract(@"\x22(\w+) ", 1, SyslogMessage)
| extend Page = extract(@"\x22\w+ (\S+)", 1, SyslogMessage)
| extend Status = extract(@"\x22 (\d{3}) ", 1, SyslogMessage)
| summarize Hits = count(), First = min(OriginalTime) by IP, Method, Page, Status
| order by IP asc, First asc
```

**Q2. Which CVE covers the password reset flow?**
Answer: `CVE-2025-58434`
Flowise 3.0.5 and earlier return a valid reset token from forgot-password without authentication, so the attacker could request a token and use it in the same second.

**Q3. What status did nginx record for the request that started the first shell?**
Answer: `499`
The exploit request was logged with status 499 and 0 bytes from `python-requests`. The client hung up because the shell kept the request open. A search for only 200 responses would have missed the exploit.

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-23 01:20) .. datetime(2026-10-23 01:22))
| where SyslogMessage startswith "nginx: 45.207.216.55"
| extend Page = extract(@"\x22\w+ (\S+)", 1, SyslogMessage)
| extend Status = extract(@"\x22 (\d{3}) ", 1, SyslogMessage)
| project OriginalTime, Page, Status, SyslogMessage
```

**Q4. Which code execution CVE fits this intrusion?**
Answer: `CVE-2025-59528`
Two CustomMCP CVEs exist. CVE-2025-8943 needs Flowise running without authentication. Every CustomMCP call without a session got 401 all week and none got 200, so authentication was on. Code only ran after the account takeover, which fits CVE-2025-59528.

```kql
LarkfieldSyslog_CL
| where SyslogMessage startswith "nginx:" and SyslogMessage has "customMCP"
| extend Status = extract(@"\x22 (\d{3}) ", 1, SyslogMessage)
| summarize Hits = count() by Status
```

### Section 3: Execution

![Section 3](03-execution.png)

**Q1. When did the attacker get a shell back to the same listener again?**
Answer: `2026-10-23 01:20:55 UTC`
Searching every table for 193.29.13.179 showed process and network rows at 22:52:39 and again at 01:20:55. The second one was a fresh exploitation after Flowise was restarted, not the first shell reconnecting. The alert only fired for the first one.

```kql
union withsource=SourceTable Larkfield*
| where OriginalTime between (datetime(2026-10-22 22:50) .. datetime(2026-10-23 04:00))
| where * has "193.29.13.179"
| project OriginalTime, SourceTable, Computer
| order by OriginalTime asc
```

**Q2. Which binary does the encoded upgrade payload run?**
Answer: `/usr/bin/bash`
I decoded the base64 and zlib payload offline, printing it instead of running it. It is a Python PTY agent with `SHELL = "/usr/bin/bash"`, and Sysmon shows `/usr/bin/bash -i` starting with python3 as its parent.

**Q3. Which process environment did the attacker dump?**
Answer: `513067, flowise`
At 22:58:03 the attacker ran `cat /proc/513067/environ` and grepped it for database, secret, pass, key and port. PID 513067 was the Flowise node process.

```kql
LarkfieldSysmonProcess_CL
| where Computer has "lk-flow01" and EventID == 1
| where CommandLine has_any ("environ", "secret") and User != "root"
| project OriginalTime, User, ProcessId, ParentImage, Image, CommandLine
| order by OriginalTime asc
```

### Section 4: Credential Access

![Section 4](04-credential-access.png)

**Q1. How did lkadmin get code running as root?**
Answer: `sudo node /tmp/decrypt.js`
`sudo -l` at 23:04:10 was followed by `sudo node /tmp/decrypt.js` at 23:06:48. Sudo rights for node mean any JavaScript can run as root (node is listed on GTFOBins).

```kql
LarkfieldSysmonProcess_CL
| where Computer has "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 22:50) .. datetime(2026-10-23 04:00))
| where Image has "sudo"
| project OriginalTime, User, ParentImage, Image, CommandLine
| order by OriginalTime asc
```

**Q2. Which Node.js library was the script missing?**
Answer: `pg`
sudo refused the `NODE_PATH` trick at 23:07:17. At 23:07:40 the attacker ran `find / -name pg -type d -path */node_modules/*`, and the script worked at 23:09:08.

**Q3. What SQL did the script run against the credential store?**
Answer: `SELECT name, "encryptedData" FROM credential`
PostgreSQL logged this statement on lk-pg01 at 23:09:08 from `flowise_app`, the same second the script ran.

```kql
LarkfieldSyslog_CL
| where OriginalTime between (datetime(2026-10-22 23:09) .. datetime(2026-10-22 23:11))
| where Computer has "lk-pg01"
| where SyslogMessage has_any ("statement", "credential", "SELECT")
| project OriginalTime, SyslogMessage
```

**Q4. Which file held the storage credential?**
Answer: `/opt/larkfield/caldermoor.env`
A plain `cat` at 23:03:04 was refused, so at 01:56:20 the attacker read it with `sudo /usr/bin/node -e ...readFileSync(...)`.

### Section 5: Lateral Movement

![Section 5](05-lateral-movement.png)

**Q1. Which key did the attacker use to log in to lk-flow01?**
Answer: `SHA256:KNsnXLJP+193vGL87PsMFWG5lJ4eO1qEFJgfJcHMtrA`
sshd accepted this key for lkadmin from 45.207.216.55 five times starting 01:23:57. The attacker listed `.ssh` and read authorized_keys about ninety seconds before. No file event exists for the change, because Sysmon does not log appends, so how the key was installed is inferred rather than observed.

```kql
LarkfieldSyslog_CL
| where Computer has "lk-flow01" and SyslogMessage has "Accepted publickey"
| extend Fingerprint = extract(@"(SHA256:\S+)", 1, SyslogMessage)
| extend FromIP = extract(@"from (\S+)", 1, SyslogMessage)
| summarize Logins = count(), First = min(OriginalTime) by Fingerprint, FromIP
```

**Q2. Which process wrote /tmp/flowise-healthcheck?**
Answer: `/usr/lib/openssh/sftp-server`
The file was created at 01:26:55 by sftp-server, so it was uploaded over the attacker's SSH session.

```kql
LarkfieldSysmonFile_CL
| where Computer has "lk-flow01" and TargetFilename has "flowise-healthcheck"
| project OriginalTime, User, ProcessId, Image, TargetFilename
```

**Q3. Which account on lk-pg01 did the attacker use, and how did it authenticate?**
Answer: `deploy, publickey`
sshd on lk-pg01 logged `Accepted publickey for deploy from 10.8.0.10`. The key was an existing trust for `lkadmin@lk-flow01`, which responders removed on 25 October.

### Section 6: Command and Control

![Section 6](06-command-and-control.png)

**Q1. Which implant PID made most of the C2 connections?**
Answer: `522978`
PID 522978 connected to 193.29.13.179:4443 5,904 times from 23 Oct 02:12 to 25 Oct 02:46. An earlier copy, PID 521597, made only 27.

```kql
LarkfieldSysmonNetwork_CL
| where Computer has "lk-flow01" and Image has "flowise-healthcheck"
| summarize Connections = count(), First = min(OriginalTime), Last = max(OriginalTime) by ProcessId, DestinationIp, DestinationPort
| order by Connections desc
```

**Q2. Average beacon interval**
Answer: `30` seconds (29.6 measured)

```kql
LarkfieldSysmonNetwork_CL
| where ProcessId == 522978 and DestinationPort == 4443
| summarize n = count(), t0 = min(OriginalTime), t1 = max(OriginalTime)
| extend AvgSeconds = datetime_diff('second', t1, t0) / (n - 1.0)
```

**Q3. Where do the lk-pg01 implants connect?**
Answer: `10.8.0.10:1234`
The lk-pg01 implants never talk to 193.29.13.179. They connect to port 1234 on lk-flow01, which relays traffic to the operator (internal proxy).

```kql
LarkfieldSysmonNetwork_CL
| where Computer has "lk-pg01" and Image has_any (".pg-maintenance", "PGWORKER")
| summarize Connections = count(), First = min(OriginalTime) by Image, ProcessId, DestinationIp, DestinationPort
```

**Q4. When did the first implant on lk-pg01 start running?**
Answer: `2026-10-23 01:53:31 UTC`
Defender for Cloud only flagged Sliver on 24 October. Sysmon shows `/tmp/.pg-maintenance` starting at 01:53:31 on 23 October, a full day earlier.

```kql
LarkfieldSysmonProcess_CL
| where Computer has "lk-pg01" and EventID == 1
| where CommandLine contains "pg-maintenance" or CommandLine contains "PGWORKER"
| project OriginalTime, User, ProcessId, ParentImage, Image, CommandLine
| order by OriginalTime asc
```

**Q5. What brought the implant back after the reboot?**
Answer: `cron, lkadmin`
At 02:11:54 lkadmin ran `crontab -l` then `crontab -`. After the reboot on 25 October, `/bin/sh -c /tmp/flowise-healthcheck &` started as lkadmin at 02:49:20 with a low boot time PID. Responders listed this crontab on 25 October but did not remove the entry.

```kql
LarkfieldSysmonProcess_CL
| where Computer has "lk-flow01" and EventID == 1
| where CommandLine has "crontab" or CommandLine has "@reboot"
| project OriginalTime, User, CommandLine
```

### Section 7: Collection

![Section 7](07-collection.png)

**Q1. Which file actually holds the client_projects data?**
Answer: `/tmp/.pg_cache.csv`
The pg_dump attempt at 01:33:27 connected but PostgreSQL logged no statement after it, so the .sql file got no data. At 01:33:46 PostgreSQL logged `COPY client_projects TO STDOUT WITH CSV HEADER`, which psql saved to the .csv file.

**Q2. When did app_reader first authenticate successfully?**
Answer: `2026-10-23 01:24:37 UTC`
Two password failures at 23:02:06, then the first `connection authorized: user=app_reader` at 01:24:37.

```kql
LarkfieldSyslog_CL
| where Computer has "lk-pg01" and SyslogMessage has "app_reader"
| where SyslogMessage has_any ("connection authorized", "authentication failed", "FATAL")
| project OriginalTime, SyslogMessage
| order by OriginalTime asc
```

**Q3. How many blobs were downloaded, and from which container?**
Answer: `55, client-documents`
Normal document checks came from Larkfield addresses all week. One group stood out: the Azure Python SDK on a Kali Linux user agent, using the account key, downloading 55 different blobs between 01:58:20 and 01:58:25. The responses were 206, so a filter on 200 would have missed them.

```kql
LarkfieldStorageBlob_CL
| where OperationName == "GetBlob"
| where OriginalTime between (datetime(2026-10-23 01:50) .. datetime(2026-10-23 04:00))
| extend Container = tostring(split(ObjectKey, "/")[2])
| summarize Downloads = count(), Blobs = dcount(ObjectKey), First = min(OriginalTime), Last = max(OriginalTime) by Container, AuthenticationType, UserAgentHeader, StatusCode
```

**Q4. Which key did the attacker hold, and would rotating it cut off the document fetcher?**
Answer: `key1, yes`
The attacker's requests were signed with key1. The legitimate document fetcher and a Logic App used SAS tokens that were also signed with key1, so rotating key1 alone would break them too.

```kql
LarkfieldStorageBlob_CL
| where OperationName == "GetBlob"
| summarize Requests = count(), First = min(OriginalTime), Last = max(OriginalTime) by UserAgentHeader, AuthenticationType, AuthenticationHash
```

### Section 8: Judgement

![Section 8](08-judgement.png)

**Q1. Is the daily curl to caldermoordocs part of the attack?**
Answer: `benign, /dev/null`
It ran from 18 October, before the intrusion, during business hours, with the official SAS link. Every call uses `curl -sS -o /dev/null -w %{http_code}`, so it only checks that each document is reachable and throws the body away.

**Q2. Seconds between reading the storage credential and the first outside use of the key**
Answer: `82`
Root read caldermoor.env at 01:56:20 and the first ListBlobs with the account key came from 45.207.216.55 at 01:57:42. This shows the same address behind the account takeover, the SSH logins and the storage theft.

```kql
LarkfieldStorageBlob_CL
| where AuthenticationType == "AccountKey"
| summarize First = min(OriginalTime) by OperationName, CallerIpAddress
| order by First asc
```

**Q3. For how many of the three PW-LARK-0001 alerts was the real parent the Flowise node process?**
Answer: `1`
Node only ever started two children, the two reverse shells. The first raised an alert. The second lost its parent name in Sysmon and raised nothing. The other two alerts were psql and pg_dump started by the implant `/tmp/flowise-healthcheck`, which matched only because its name contains "flowise".

```kql
LarkfieldSysmonProcess_CL
| where Computer has "lk-flow01" and EventID == 1
| where ParentProcessId in (513067, 520173)
| project OriginalTime, ProcessId, ParentProcessId, Image, CommandLine
```

**Q4. Which file did the attacker clean up on lk-pg01?**
Answer: `/home/deploy/.bash_history`
The attacker's last command on lk-pg01 was `cat /dev/null` at 02:30:24. The redirect is handled by bash, so it is not in the command line, but a file event shows bash rewriting `/home/deploy/.bash_history` in the same second. PW-LARK-0009 only watches `/var/log`.

```kql
LarkfieldSysmonFile_CL
| where Computer has "lk-pg01"
| where OriginalTime between (datetime(2026-10-23 02:30:20) .. datetime(2026-10-23 02:30:30))
| project OriginalTime, User, Image, TargetFilename
```

**Q5. Human or AI agent?**
Answer: `human, 02:19:51`
At 02:19:51 a command reached command-not-found starting with `&#27 [200~chmod`, which is a bracketed paste marker from a person pasting into a terminal. Typos, retries and gaps of minutes between commands support the same call.

## Indicators of Compromise

| Type | Value | Notes |
|---|---|---|
| IP | 45.207.216.55 | Account takeover, SSH logins, storage downloads |
| IP:port | 193.29.13.179:9001 | Reverse shell listener |
| IP:port | 193.29.13.179:4443 | C2 for /tmp/flowise-healthcheck |
| IP:port | 10.8.0.10:1234 | Internal pivot used by lk-pg01 implants |
| SSH key | SHA256:KNsnXLJP+193vGL87PsMFWG5lJ4eO1qEFJgfJcHMtrA | Attacker key for lkadmin on lk-flow01 |
| File | /tmp/flowise-healthcheck | Implant on lk-flow01 |
| File | /tmp/.pg-maintenance, /tmp/PGWORKER, /tmp/PGWORKER2 | Implants on lk-pg01 |
| File | /tmp/decrypt.js | Credential decryption script |
| File | /tmp/.pg_cache.csv | Exported client_projects table |
| User agent | azsdk-python-storage-blob ... kali | Storage downloads with the account key |

## MITRE ATT&CK Mapping

| Tactic | Technique |
|---|---|
| Initial Access | T1190 Exploit Public-Facing Application |
| Execution | T1059.004 Unix Shell, T1059.006 Python |
| Persistence | T1098.004 SSH Authorized Keys, T1053.003 Cron |
| Privilege Escalation | T1548.003 Sudo and Sudo Caching |
| Defense Evasion | T1036.005 Match Legitimate Name or Location, T1070.003 Clear Command History |
| Credential Access | T1552 Unsecured Credentials, T1552.001 Credentials In Files, T1555 Credentials from Password Stores |
| Lateral Movement | T1021.004 Remote Services: SSH |
| Command and Control | T1105 Ingress Tool Transfer, T1573.002 Asymmetric Cryptography, T1090.001 Internal Proxy |
| Collection | T1530 Data from Cloud Storage |
| Exfiltration | T1567.002 Exfiltration to Cloud Storage |
| Benign activity identified | T1651 Cloud Administration Command, T1070.002 Clear Linux System Logs |

## Detection Gaps and Recommendations

1. **Patch Flowise** to 3.0.6 or later to close CVE-2025-58434 and CVE-2025-59528, and keep the admin interface off the internet.
2. **Match on process lineage, not names.** PW-LARK-0001 missed the second shell because the parent name was lost, and fired twice on the implant because its name contained "flowise". Using ParentProcessId or ProcessGuid would fix both.
3. **Do not alert only on success codes.** The exploit returned 499 and the blob downloads returned 206.
4. **Remove sudo rights for interpreters** like node. Any script can run as root through them.
5. **Finish persistence cleanup.** The lkadmin cron entry survived the response and restarted the implant after the reboot. Also check lkadmin's authorized_keys for the attacker's key.
6. **Plan the storage key rotation.** Reissue the fetcher and Logic App SAS tokens from key2 first, then rotate key1, or move them to managed identity.
7. **Watch for history wipes outside /var/log**, such as writes to `.bash_history`.
8. **Reduce the detection delay.** The Sliver alert came about 24 hours after the implant started.
9. **Remove the SSH trust** from lkadmin@lk-flow01 to deploy@lk-pg01 unless it is required.

## Diamond Model of Intrusion Analysis

| Feature | Description |
|---|---|
| Adversary | Unknown operator. A bracketed paste artifact in the shell points to a human typing live, not a fully automated tool. |
| Capability | Flowise CVE-2025-58434 chained to CVE-2025-59528, reverse shells, a Python PTY agent, sudo node privilege escalation, an implant disguised as a health check, SSH keys and cron for persistence, and an Azure Storage key used to download blobs |
| Infrastructure | 193.29.13.179 (reverse shell on 9001, C2 on 4443), 45.207.216.55 (SSH with the attacker's key), internal pivot through 10.8.0.10:1234 |
| Victim | Larkfield Consulting (fictional): the Flowise server lk-flow01, the database server lk-pg01, and the client-documents storage container |

## Lessons Learned

* Converting every time to UTC first saved me from several wrong conclusions.
* Checking what is normal on other days was the fastest way to separate attacker activity from admin noise.
* Some of the most useful answers were things that did **not** happen: a reset that failed, a pg_dump that wrote nothing, a curl that throws its output away.
* It matters to separate what the logs prove from what I am inferring, for example how the attacker's SSH key was installed.

## Tools

Microsoft Defender Advanced Hunting, Microsoft Sentinel, KQL.

---
*This hunt took place in a simulated lab environment created for the Log(N) Pacific Cyber Range community threat hunt. All organisations, hosts and data are fictional. Credential values in the logs were replaced with non-working values and are left out of this report.*
