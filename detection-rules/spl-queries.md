# SPL Detection & Investigation Queries

Queries I use in my Splunk home lab. Field names vary by environment — I use `coalesce()` so each query tolerates common field-name variants. Thresholds are lab starting points and must be tuned to a real baseline. Each query produces *evidence*; the verdict still requires correlation across sources.

## 1. Phishing — did the user reach the page, and did they submit?
```spl
index=* ("DOMAIN_VALUE" OR "URL_VALUE" OR "SENDER_VALUE")
| eval src=coalesce(SourceIP,src_ip,src,client_ip), user=coalesce(User,user,username,Recipient,recipient), result=coalesce(Action,action,status), url=coalesce(URL,url,uri)
| table _time datasource src user url http_method result
| sort _time
```
**Detects:** the full email → DNS → firewall → proxy chain for a phishing indicator, plus other recipients.
**Why it matters:** delivery alone is not compromise. `GET /login` = page loaded; `POST /login/submit` = data submitted (suspected credential compromise).
**Investigate:** scope all recipients, check POSTs, then look for logins after submission.

## 2. Brute force — many failures, one account
```spl
index=* (datasource=auth OR sourcetype=*auth*)
| eval src=coalesce(SourceIP,src_ip,src), user=coalesce(User,user,username), outcome=lower(coalesce(Action,action,status,result))
| where match(outcome,"fail|denied|invalid")
| bin _time span=5m
| stats count AS failures dc(user) AS targeted_users values(user) AS users by _time src
| where failures>=10
| sort - failures
```
**Detects:** high failure volume per source in 5 minutes. `targeted_users = 1` suggests brute force; many users suggests password spray.
**Investigate:** check for a success after the failures — that flips attempt to compromise.

## 3. Success after failures (the verdict-driver)
```spl
index=* (datasource=auth OR sourcetype=*auth*)
| eval src=coalesce(SourceIP,src_ip,src), user=coalesce(User,user,username), outcome=lower(coalesce(Action,action,status,result))
| bin _time span=15m
| stats count(eval(match(outcome,"fail|denied"))) AS failures count(eval(match(outcome,"success|allowed"))) AS successes by _time src user
| where failures>=5 AND successes>=1
| sort - failures
```
**Detects:** accounts with a success inside a failure-heavy window.
**Investigate:** confirm ordering in raw events; success from the attack IP = reset + revoke sessions + escalate.

## 4. Suspicious process execution (LOLBins / encoded PowerShell)
```spl
index=* (datasource=edr OR datasource=windows OR sourcetype=*sysmon*)
| eval host=coalesce(Host,host), process=lower(coalesce(ProcessName,process_name,Image)), cmd=lower(coalesce(CommandLine,command_line)), parent=coalesce(ParentImage,parent_process)
| where match(process,"powershell|cmd.exe|wscript|mshta|rundll32") OR match(cmd,"-enc|-encodedcommand|downloadstring|frombase64string|vssadmin|psexec")
| table _time host user parent process cmd
| sort _time
```
**Detects:** Office→PowerShell chains, shadow-copy deletion, PsExec lateral movement.
**Investigate:** parent process and signer/change context decide — SCCM deployment is benign, WINWORD parent is not.

## 5. Impossible travel / unusual successful logins
```spl
index=* (datasource=auth OR sourcetype=*auth*)
| eval src=coalesce(SourceIP,src_ip,src), user=coalesce(User,user,username), outcome=lower(coalesce(Action,action,status,result))
| where match(outcome,"success|allowed") AND isnotnull(src)
| iplocation src
| stats count min(_time) AS first_seen max(_time) AS last_seen values(Country) AS countries by user src
| convert ctime(first_seen) ctime(last_seen)
| sort user first_seen
```
**Detects:** successful logins by geography per user.
**Investigate:** read the reason field first — corporate VPN exit + same device + MFA = likely false positive; session-token reuse without MFA = escalate.

## 6. Port scanning
```spl
index=* (datasource=firewall OR sourcetype=*firewall*)
| eval src=coalesce(SourceIP,src_ip,src), dest=coalesce(DestinationIP,dest_ip,dest), dport=coalesce(DestinationPort,dest_port,dport), result=lower(coalesce(Action,action,status))
| bin _time span=5m
| stats count AS attempts dc(dport) AS unique_ports values(result) AS actions by _time src dest
| where unique_ports>=15
| sort - unique_ports
```
**Detects:** one source probing many ports on one target.
**Investigate:** internal source? Verify scanner identity/schedule. External + all blocked + no follow-on = document and close.

## 7. C2 beaconing (regular intervals)
```spl
index=* (datasource=firewall OR datasource=proxy)
| eval src=coalesce(SourceIP,src_ip,src), dest=coalesce(DestinationIP,dest_ip,dest), dport=coalesce(DestinationPort,dest_port,dport)
| sort 0 src dest _time
| streamstats current=f last(_time) AS previous_time by src dest dport
| eval gap=_time-previous_time
| where gap>0
| stats count AS intervals avg(gap) AS avg_gap stdev(gap) AS stdev_gap by src dest dport
| eval regularity=round(stdev_gap/avg_gap,3)
| where intervals>=10 AND avg_gap>=20 AND avg_gap<=900 AND regularity<0.20
| sort regularity
```
**Detects:** machine-regular outbound connections (low interval variance).
**Investigate:** correlate with process execution on the host; rare destination + encoded PowerShell parent = isolate and escalate. Legitimate updaters can beacon too — context decides.

## 8. DNS tunneling
```spl
index=* (datasource=dns OR sourcetype=*dns*)
| eval src=coalesce(SourceIP,src_ip,src), query=lower(coalesce(Query,query,url,domain)), qlen=len(query)
| rex field=query "(?<parent_domain>[^.]+\.[^.]+)$"
| bin _time span=15m
| stats count AS requests dc(query) AS unique_queries avg(qlen) AS avg_length by _time src parent_domain
| where requests>=50 AND unique_queries>=40 AND avg_length>=40
| sort - requests
```
**Detects:** high-volume, long, unique subdomains under one parent domain.
**Investigate:** identify the generating process (e.g., nslookup TXT from cmd.exe), block the domain, scope data access.

## 9. Large outbound transfer / web uploads
```spl
index=* (datasource=proxy OR datasource=firewall)
| eval src=coalesce(SourceIP,src_ip,src), user=coalesce(User,user,username), url=coalesce(URL,url,uri), method=upper(coalesce(Method,http_method)), bytes_out=coalesce(BytesOut,bytes_out,bytes_sent)
| where method="POST" OR method="PUT"
| stats count AS uploads sum(bytes_out) AS total_bytes values(url) AS urls by src user
| eval total_mb=round(total_bytes/1024/1024,2)
| where total_mb>=50
| sort - total_mb
```
**Detects:** bulk uploads to external destinations.
**Investigate:** identity (service account vs user), destination (internal RFC 1918 vs personal file-share), schedule, and staging activity (archiving) before the upload.
