# Timeroast – MS-SNTP Hash Extractor

This script performs an **NTP Timeroast attack** against a Windows Domain Controller (DC) acting as an NTP server.  
It exploits the **MS-SNTP** authentication mechanism to obtain password hashes for Active Directory computer accounts.

## 📜 Description

The attack sends specially crafted **NTP requests** containing different RIDs (Relative Identifiers).  
When the target DC responds, the reply includes data that can be used to compute:

