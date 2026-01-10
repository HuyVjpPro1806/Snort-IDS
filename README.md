<img width="483" height="55" alt="image" src="https://github.com/user-attachments/assets/999eca01-4db1-467a-8c36-022a4a81d8a1" /># Snort IDS with Cyber Kill Chain Detection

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
  > ![Stage 1 Attack](images/image1.png)

* **Detection:** Snort flags the IP and sets a `flowbit` tag (`host.viewed_source`) to mark it as suspicious.
  * **Rule Setup:**
  
    ![Stage 1 Setup](images/image0.png)
  * **Displayed Results:**
  
    ![Stage 1 Result](images/image2.png)

### Stage 2: Initial Access (Command Injection)
* **Attack:** Exploiting Command Injection vulnerability in DVWA to gain a reverse shell (`www-data`).

  **1. Listener Setup (Port 4444):**
  > ![Stage 2 Listen](images/image3.png)

  **2. Payload Injection:**
  > ![Stage 2 Payload](images/image4.png)

  **3. Reverse Shell Established:**
  > ![Stage 2 Connection](images/image5.png)
  > ![Stage 2 Result](images/image7.png)
  *(The Kali machine received the shell with www-data privileges)*

* **Detection:** A **CRITICAL** alert is triggered **ONLY** if the attack comes from an IP previously tagged in Stage 1.
  * **Rule Setup:**
  
    ![Stage 2 Setup](images/image6.png)
  * **Displayed Results:**
  
    ![Stage 2 Alert](images/image8.png)

* **Technique:** `flowbits:isset,host.viewed_source`

### Stage 3: Privilege Escalation
* **Attack:** Exploiting `vsftpd 2.3.4` backdoor to gain **root** access.

  **Internal Reconnaissance:**
  > ![Stage 3 Recon](images/image9.png)
  *(Scan results confirm the existence of vsftpd 2.3.4)*

  **3.1. Triggering the Backdoor (The Intent):**
  > ![Stage 3 Trigger](images/image10.png)
  *(Attacker sends malicious `USER user:)` via Telnet to port 21)*

  **3.2. Establishing Connection (The Compromise):**
  > ![Stage 3 Connect](images/image11.png)
  *(Attacker connects to the newly opened backdoor port 6200)*

* **Detection Logic (Layered Defense):**
  * **Rule 3.1 (Intent Detection):** Detects the signature `:)` in FTP traffic using Regex (`pcre`).
    * *Significance:* Early warning of an exploitation attempt.
    ![Stage 3.1 Rule](images/image12.png)

  * **Rule 3.2 (Success Confirmation):** Detects the TCP flow to the non-standard port `6200`.
    * *Significance:* Confirms the host is compromised and the attacker has root access.
    ![Stage 3.2 Rule](images/image13.png)

  * **Final Result:** The Snort IDS system generated two separate alerts in the exact sequence of the attack.

    ![Stage 3 Alerts](images/image15.png)

* **Technique:** `pcre` (Regex) & Port Monitoring

### Stage 4: Data Exfiltration
* **Attack:** Stealing `/etc/passwd` and sending it to the attacker via netcat on port `8888`.

  **1. Attacker Setup (Listener):**
  > ![Stage 4 Listener](images/image16.png)
  *(The attacker's machine is listening on port 8888)*

  **2. Execution (Data Transfer):**
  > ![Stage 4 Execution](images/image17.png)
  *(Reading `/etc/passwd` and redirecting it to netcat connection)*

  **3. Exfiltration Success:**
  > ![Stage 4 Success](images/image19.png)
  *(The file `received_passwd.txt` has been successfully created with stolen content)*

* **Detection:** Triggers when a local host initiates an outbound connection to a high port with a large payload size (`dsize:>100`).

  * **Rule Setup:**
    
    ![Stage 4 Rule](images/image18.png)

  * **Displayed Results:**
    
    ![Stage 4 Alert](images/image20.png)

### Stage 5: Persistence (C2 Beaconing)
* **Attack:** A Cron job creates a reverse shell to the attacker every minute on port `9001`.

  **1. Attacker Setup (Listener):**
  > ![Stage 5 Listener](images/image21.png)
  *(Open a listener on port 9001)*

  **2. Execution (Cron Job Creation):**
  > ![Stage 5 Cronjob](images/image22.png)
  *(Create a cron job that runs every minute, connecting to port 9001)*

  **3. Persistence Established:**
  > ![Stage 5 Shell](images/image24.png)
  *(Approximately one minute later, the terminal receives a shell connection with root privileges)*

* **Detection:** Uses `threshold` to detect periodic outbound connections, identifying the heartbeat of a C2 channel.

  * **Rule Setup:**
    
    ![Stage 5 Rule](images/image23.png)

  * **Displayed Results:**
    
    ![Stage 5 Alert](images/image25.png)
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
