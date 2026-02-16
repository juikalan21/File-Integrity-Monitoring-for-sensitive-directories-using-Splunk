# File-Integrity-Monitoring-for-sensitive-directories-using-Splunk

## Objective
Monitor and detect unauthorized modifications, deletions, or attribute changes in sensitive directories (e.g. `/etc/`) using `auditd` for local, real-time monitoring and Splunk for centralized log analysis. This guide shows how to install and configure `auditd`, add file monitoring rules, forward audit logs to Splunk Universal Forwarder, simulate unauthorized changes, and investigate events.

---

## Prerequisites
- An **Ubuntu** server with `sudo` privileges.
- `auditd` installed.
- Splunk Universal Forwarder installed and configured to forward logs to your Splunk indexer.
- A directory or file to monitor (examples: `/etc/`, `/etc/passwd`).

---

## Table of Contents
1. Install & enable `auditd`  
2. Add file monitoring rules  
3. Configure Splunk Universal Forwarder to monitor audit logs  
4. Simulate unauthorized changes (test events)  
5. List & search audit events (`ausearch`, `auditctl`)  
6. Analyze audit log example & recommended Splunk searches  
7. Incident response steps  
8. Conclusion

---

## 1. Install & enable `auditd`

```bash
sudo apt update
sudo apt install auditd -y

# Start and enable
sudo systemctl start auditd
sudo systemctl enable auditd

# Verify status
sudo systemctl status auditd
```

---

## 2. Add Audit Rules for File Integrity Monitoring

Open the audit rules file (create if missing):

```bash
sudo nano /etc/audit/rules.d/audit.rules
```

Add a rule to monitor `/etc/` for writes and attribute changes and tag events with a keyword:

```text
-w /etc/ -p wa -k file_integrity
```

Explanation:
- `-w /etc/` — Watch the specified directory.
- `-p wa` — Permissions to monitor: `w` write, `a` attribute changes.
- `-k file_integrity` — Keyword to tag events for easy searching (e.g., `file_integrity`).

Reload `auditd` rules:

```bash
sudo service auditd restart
```

Verify rules loaded:

```bash
sudo auditctl -l
```

(You should see the `/etc/ -p wa -k file_integrity` rule listed.)

---

## 3. Configure Splunk Universal Forwarder to Monitor `auditd` Logs

Edit the Universal Forwarder `inputs.conf` (path depends on your forwarder install; example path below):

```bash
sudo nano /opt/splunkforwarder/etc/system/local/inputs.conf
```

Add an entry to monitor the audit log file:

```conf
[monitor:///var/log/audit/audit.log]
sourcetype = auditd
index = linux_file_integrity
```

Save and restart the Splunk forwarder:

```bash
sudo /opt/splunkforwarder/bin/splunk restart
```

Verify forwarding in Splunk by running a search (see Splunk queries below).

---

## 4. Simulate Unauthorized Changes (Test Cases)

### Modify a file (simulate unauthorized modification)
Make a non-destructive change to `/etc/passwd` for testing (ensure you know what you change; prefer a copy/test file in `/etc/` for safety):

```bash
sudo cp /etc/passwd /etc/passwd.bak        # backup before testing
sudo nano /etc/passwd                      # make a small harmless edit, then save
```

### Delete a test file
Create and delete a non-critical file in `/etc/`:

```bash
sudo touch /etc/testfile
sudo rm /etc/testfile
```

### List audit logs for the test events
Use `ausearch` to search by the `file_integrity` key:

```bash
sudo ausearch -k file_integrity
```

---

## 5. Verify & List Audit Events

- List current rules:
```bash
sudo auditctl -l
```

- Search events by keyword:
```bash
sudo ausearch -k file_integrity
```

- To get a human-friendly report of a specific event id:
```bash
sudo aureport -k              # summary by key
sudo aureport --summary       # summary report
```

---

## 6. Analyze Audit Log Example & Splunk Searches

### Example raw audit entry (from your logs)
```
type=SYSCALL msg=audit(1667829100.123:123): arch=c000003e syscall=2 success=yes exit=0 a0=7ffc12345 a1=80400 a2=1 items=2 ppid=2345 pid=4567 auid=1000 uid=0 gid=0 euid=0
```

**Field breakdown (common fields):**
- `type=SYSCALL` — Audit record type (a syscall was recorded).
- `msg=audit(1667829100.123:123)` — Timestamp & event sequence ID (`1667829100.123` = epoch timestamp, `:123` = audit event id).
- `arch=c000003e` — CPU architecture indicator.
- `syscall=2` — System call number (syscall id; meaning depends on architecture; often related to open/openat).
- `success=yes` / `exit=0` — Whether syscall succeeded and its return code.
- `a0=... a1=... a2=...` — Syscall arguments (hex/pointers).
- `items=2` — Number of file objects reported with the syscall record.
- `ppid=2345` / `pid=4567` — Parent PID and PID of the process performing the action.
- `auid=1000` — Audit user ID (original user who started the session; good to identify the real user).
- `uid=0` / `euid=0` / `gid=0` — Effective user/group IDs of the process.

> Note: `auid` is often the most useful field to map back to a non-root user who initiated the session.

### Useful Splunk searches
Search for all file integrity events forwarded to Splunk:
```spl
index=linux_file_integrity sourcetype=auditd
```

Search for the keyword `file_integrity`:
```spl
index=linux_logs sourcetype=auditd key="file_integrity"
# or:
index=linux_file_integrity sourcetype=auditd key="file_integrity"
```

Search for events by `auid` (identify the user who made changes):
```spl
index=linux_file_integrity sourcetype=auditd auid=1000
```

Search for writes/deletes on `/etc/` (example parsing may differ by sourcetype; adapt to your auditd parsing):
```spl
index=linux_file_integrity sourcetype=auditd "/etc/" | table _time, host, pid, auid, uid, syscall, success, msg
```

### Dashboard suggestions
Create Splunk panels for:
- Files most frequently modified (top file paths).
- Users (auid) responsible for changes (top auids).
- Timeline (events per hour/day) to spot spikes.
- Recent `success=no` or suspicious syscall return codes.

---

## 7. Incident Response (IR) Steps

1. **Identify the user**  
   - Extract `auid` from the audit record to map to the human user account.
   - Cross-reference with login/session logs (`last`, `journalctl`, /var/log/auth.log).

2. **Contain & restore**  
   - If critical files were tempered/deleted, restore from backups (e.g., `/etc/passwd.bak`).
   - Replace compromised files with verified known-good copies.

3. **Collect forensic evidence**  
   - Preserve `audit.log` and system logs (copy to a secure location).
   - Record process info (`pid`, `ppid`, binary path) and network connections if relevant.

4. **Remediate & harden**  
   - Check and adjust file permissions and ownership on sensitive files.
   - Limit sudo rights and implement least privilege.
   - Review user accounts and rotate credentials as required.

5. **Implement additional controls**  
   - Use stricter ACLs, `chattr +i` for files that must not change (use carefully).
   - Integrate alerting in Splunk to notify admins on `file_integrity` events.
   - Regularly audit and test restore procedures.

---

## 8. Notes & Tips
- Use non-destructive test files for learning/testing in `/etc/` (avoid editing critical system files without backups).
- `syscall` numbers and semantics vary by architecture: correlate `syscall` with audit records that include `path` and `name` records for context (audit produces multiple record types).
- Consider adding separate rules for specific files (e.g., `-w /etc/passwd -p wa -k passwd_changes`) to get more granular alerts.
- Monitor `/var/log/audit/audit.log` rotation and forwarding configuration to ensure no gaps.

---

## Conclusion
Combining `auditd` for file integrity monitoring and Splunk for centralized search and alerting provides a robust framework for detecting and investigating unauthorized changes to critical system files. Use the rules and Splunk searches above to build dashboards and automatic alerts to improve detection and response.

---

## Example Commands Summary (copy/paste)
```bash
# Install auditd
sudo apt update
sudo apt install auditd -y
sudo systemctl start auditd
sudo systemctl enable auditd
sudo systemctl status auditd

# Add rule (edit file)
sudo nano /etc/audit/rules.d/audit.rules
# add line:
# -w /etc/ -p wa -k file_integrity
sudo service auditd restart
sudo auditctl -l

# Test events
sudo cp /etc/passwd /etc/passwd.bak
sudo nano /etc/passwd
sudo touch /etc/testfile
sudo rm /etc/testfile

# Search audit logs
sudo ausearch -k file_integrity

# Splunk forwarder reload (example path)
sudo /opt/splunkforwarder/bin/splunk restart
```

---

### Raw auditd example (full command string)
```
type=SYSCALL msg=audit(1667829100.123:123): arch=c000003e syscall=2 success=yes exit=0 a0=7ffc12345 a1=80400 a2=1 items=2 ppid=2345 pid=4567 auid=1000 uid=0 gid=0 euid=0
```
