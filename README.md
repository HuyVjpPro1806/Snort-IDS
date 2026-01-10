# Snort IDS with Cyber Kill Chain Detection

> **Implementation of a Network Intrusion Detection System (NIDS) using Snort to detect a multi-stage Cyber Kill Chain attack scenario on Linux environment.**

![Project Status](https://img.shields.io/badge/Status-Completed-success)
![Snort Version](https://img.shields.io/badge/Snort-2.9.x-blue)
![Platform](https://img.shields.io/badge/Platform-Ubuntu%20%7C%20Kali%20%7C%20Metasploitable-orange)

## Project Overview

This project demonstrates the deployment and configuration of **Snort IDS** to detect sophisticated attack vectors. Unlike traditional signature-based detection, this project focuses on **Event Correlation** and **Behavioral Analysis** to monitor a complete attack lifecycle—from initial reconnaissance to persistence.

The system is tested against a 5-stage attack scenario involving Web Application attacks, Privilege Escalation, and C2 Beaconing.

## Network Topology

The lab environment consists of three virtual machines:

| Role | OS | IP Address | Description |
| :--- | :--- | :--- | :--- |
| **Attacker** | Kali Linux | `192.168.253.135` | Performs the Cyber Kill Chain attacks. |
| **IDS** | Ubuntu Server | `192.168.253.153` | Runs Snort 2.9 in NIDS mode with custom rules. |
| **Victim** | Metasploitable 2 | `192.168.253.157` | Vulnerable target hosting DVWA and vsftpd 2.3.4. |

## Key Features

* **Flowbits Correlation:** Links separate events (Reconnaissance + Exploit) to reduce false positives and identify confirmed attacks.
* **Behavioral Analysis:** Detects Data Exfiltration based on traffic direction and payload size, not just signatures.
* **Thresholding:** Identifies C2 Beaconing (Persistence) by analyzing connection frequency.
* **Protocol Analysis:** Deep packet inspection of FTP and HTTP traffic.

## Attack Scenarios & Detection Logic

This project simulates and detects a **5-Stage Cyber Kill Chain**:

### Stage 1: Web Reconnaissance
* **Attack:** Attacker views the source code of the web application (`view_source.php`) to find logic errors.

    <img width="427" height="362" alt="image" src="https://github.com/user-attachments/assets/1609350e-5171-45f0-961d-4a0cbc2c61e4" />


* **Detection:** Snort flags the IP and sets a `flowbit` tag (`host.viewed_source`) to mark it as suspicious.

    <img width="499" height="34" alt="image" src="https://github.com/user-attachments/assets/b0e43062-4034-4223-b3ce-4f6df08e4eef" />
  
### Stage 2: Initial Access (Command Injection)
* **Attack:** Exploiting Command Injection vulnerability in DVWA to gain a reverse shell (`www-data`).
  
      Listen on port 4444
    <img width="243" height="69" alt="image" src="https://github.com/user-attachments/assets/4546922c-4a6a-4263-a1f5-ec6a18e53fe5" />

      Payload injection
    <img width="363" height="61" alt="image" src="https://github.com/user-attachments/assets/e134d87b-fcba-4f26-bdb6-d43f4db2caad" />

      Successful Reverse Shell Connection
    <img width="391" height="79" alt="image" src="https://github.com/user-attachments/assets/a3e89198-df30-4529-8542-d5d78401ed22" />


* **Detection:** A **CRITICAL** alert is triggered ONLY if the attack comes from an IP previously tagged in Stage 1.
* *Technique:* `flowbits:isset,host.viewed_source`

### Stage 3: Privilege Escalation
* **Attack:** Exploiting `vsftpd 2.3.4` backdoor to gain **root** access.
* **Detection:** 1.  Detects the malicious smiley face `:)` in the USER command (Intent).
    2.  Detects the successful connection to backdoor port `6200` (Compromise Confirmation).

### Stage 4: Data Exfiltration
* **Attack:** Stealing `/etc/passwd` and sending it to the attacker via netcat on port `8888`.
* **Detection:** Triggers when a local host initiates an outbound connection to a high port with a large payload size (`dsize:>100`).

### Stage 5: Persistence (C2 Beaconing)
* **Attack:** A Cron job creates a reverse shell to the attacker every minute on port `9001`.
* **Detection:** Uses `threshold` to detect periodic outbound connections, identifying the heartbeat of a C2 channel.

## 📝 Custom Rules Snippet

Below are examples of the advanced rules used in `local.rules`:

```snort
# STAGE 1: Reconnaissance (Trigger)
# Detects access to source code and tags the IP as suspicious using 'flowbits'
alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (msg:"view_source accessed"; flow:to_server,established; uricontent:"/view_source"; nocase; flowbits:set,host.viewed_source; sid:9000041; rev:2;)

# STAGE 2: Initial Access (Correlation)
# CRITICAL alert if Command Injection comes from the previously tagged IP
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"[Flowbits] CRITICAL - Confirmed Attack from Known Recon Host"; flow:to_server,established; content:"nc"; http_client_body; pcre:"/(\x3b|&&)/"; flowbits:isset,host.viewed_source; sid:9000042; rev:2;)

# STAGE 3: Privilege Escalation (Intent & Success)
# 3.1 Detect intent: Malicious smiley ":)" in FTP user
alert tcp $EXTERNAL_NET any -> $HOME_NET 21 (msg:"EXPLOIT vsftpd 2.3.4 backdoor attempt - USER contains smiley \":)\""; flow:to_server,established; pcre:"/^(USER)\s+\S*:\)/i"; sid:1000006; rev:1; classtype:attempted-admin; reference:cve,2011-2523;)

# 3.2 Detect success: Connection to the backdoor port 6200
alert tcp $EXTERNAL_NET any -> $HOME_NET 6200 (msg:"MALWARE-CNC vsftpd 2.3.4 backdoor connection to port 6200"; flow:to_server,established; sid:1000007; rev:1; classtype:trojan-activity; reference:cve,2011-2523;)

# STAGE 4: Data Exfiltration (Behavioral)
# Detects large payload sending to external high ports
alert tcp $HOME_NET any -> $EXTERNAL_NET 1024: (msg:"Potential Data Exfiltration Detected"; flow:to_server,established; flags:PA; dsize:>100; sid:1000009; rev:1; classtype:policy-violation;)

# STAGE 5: Persistence (Thresholding)
# Detects C2 Beaconing (periodic connections)
alert tcp $HOME_NET 1024: -> $EXTERNAL_NET 1024: (msg:"CRITICAL - C2 Beaconing from COMPROMISED Host"; flow:to_server,established; threshold:type limit, track by_src, count 1, seconds 120; sid:9000075; rev:1; classtype:trojan-activity;)
```
## Authors:

#### Tran Nguyen Nhat Huy 

#### Do Doan Duy Hoang

University of Technology and Education HCMC - Faculty of Information Technology
