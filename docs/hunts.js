// Read-only starting points for analysts. All searches are user initiated.
export const hunts = [
  {
    technique: "T1059",
    title: "Office spawning a shell",
    hypothesis:
      "A document may have triggered a scripting engine or command shell.",
    investigate:
      "Inspect the document origin, full process tree and subsequent network activity. Check approved macros and Office add-ins before escalating.",
    scope: "Windows process creation · 7 days",
    kql: 'DeviceProcessEvents\n| where Timestamp >= ago(7d)\n| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")\n| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe")\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine\n| order by Timestamp desc',
    spl: 'index=YOUR_INDEX earliest=-7d latest=now parent_process_name IN ("winword.exe","excel.exe","powerpnt.exe","outlook.exe") process_name IN ("cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe")\n| table _time dest user parent_process_name parent_process process_name process\n| sort 0 - _time',
  },
  {
    technique: "T1059.001",
    title: "Encoded PowerShell arguments",
    hypothesis:
      "Encoded commands may conceal unexpected execution on endpoints.",
    investigate:
      "Review the parent, account and command context. Compare with scheduled administration and deployment tools. Never execute recovered content.",
    scope: "Windows process command lines · 7 days",
    kql: 'DeviceProcessEvents\n| where Timestamp >= ago(7d)\n| where FileName in~ ("powershell.exe", "pwsh.exe")\n| where ProcessCommandLine matches regex @"(?i)\\s-(enc|encodedcommand)\\s+"\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine\n| order by Timestamp desc',
    spl: 'index=YOUR_INDEX earliest=-7d latest=now process_name IN ("powershell.exe","pwsh.exe")\n| regex process="(?i)[[:space:]]-(enc|encodedcommand)[[:space:]]+"\n| table _time dest user parent_process_name process\n| sort 0 - _time',
  },
  {
    title: "Repeated connections from one device",
    hypothesis:
      "A destination contacted repeatedly by a single device may warrant closer inspection.",
    investigate:
      "Review connection timing, process signature and destination ownership. Exclude routine updates, monitoring and device-specific SaaS traffic. Counts alone do not prove beaconing.",
    scope: "Successful outbound connections · 24 hours · 20+ events",
    kql: 'DeviceNetworkEvents\n| where Timestamp >= ago(1d) and ActionType == "ConnectionSuccess"\n| where RemoteIPType == "Public" and isnotempty(DeviceId)\n| summarize Events=count(), Devices=make_set(DeviceId, 2), ExampleDevice=take_any(DeviceName), Processes=make_set(InitiatingProcessFileName, 10) by RemoteIP, RemotePort\n| where array_length(Devices) == 1 and Events >= 20\n| order by Events desc',
    spl: "index=YOUR_INDEX earliest=-24h latest=now direction=outbound action=allowed dest_ip=* src=*\n| stats count AS events dc(src) AS devices values(src) AS sources BY dest_ip dest_port\n| where devices=1 AND events>=20\n| sort 0 - events",
    note: "In Splunk, restrict to internet egress and verify that src identifies a device before NAT. Allowed traffic may include unsuccessful attempts.",
  },
  {
    title: "New logon startup entries",
    technique: "T1547.001",
    hypothesis:
      "A new Run or RunOnce value may cause an unexpected program to start at logon.",
    scope: "Windows registry writes · 7 days",
    investigate:
      "Compare the writer, target path and signer with the software rollout history. Check whether a later logon actually launched the target. Exclude approved installers only after verification.",
    kql: 'DeviceRegistryEvents\n| where Timestamp >= ago(7d) and ActionType == "RegistryValueSet"\n| where RegistryKey endswith @"\\CurrentVersion\\Run" or RegistryKey endswith @"\\CurrentVersion\\RunOnce"\n| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData\n| order by Timestamp desc',
    spl: 'index=YOUR_INDEX earliest=-7d latest=now EventCode=13\n| regex TargetObject="(?i)\\\\\\\\CurrentVersion\\\\\\\\Run(Once)?\\\\\\\\"\n| table _time host User Image TargetObject Details\n| sort 0 - _time',
    note: "Use Sysmon registry value set events and verify your TargetObject and Details field names.",
  },
  {
    title: "Scheduled tasks outside the baseline",
    technique: "T1053.005",
    hypothesis:
      "A process creating a task outside a known deployment window may warrant a persistence review.",
    scope: "Windows process creation · 7 days",
    investigate:
      "Inspect the parent process, principal, task target and creation time. Cross-check the task registration log and the change calendar. This search sees command-line attempts, not all task registrations.",
    kql: 'DeviceProcessEvents\n| where Timestamp >= ago(7d)\n| where FileName =~ "schtasks.exe" and ProcessCommandLine contains "/create"\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine\n| order by Timestamp desc',
    spl: 'index=YOUR_INDEX earliest=-7d latest=now process_name="schtasks.exe" process="*/create*"\n| table _time dest user parent_process_name process\n| sort 0 - _time',
  },
  {
    title: "Remote sign-ins across several devices",
    technique: "T1078",
    hypothesis:
      "One account reaching several machines through remote interactive sessions may indicate unexpected account use.",
    scope: "Remote interactive logons · 24 hours · 3+ devices",
    investigate:
      "Group by account domain and source. Verify identity, MFA, approved jump hosts and help desk activity. Compare with the user's usual targets and check the sessions that followed.",
    kql: 'DeviceLogonEvents\n| where Timestamp >= ago(1d) and ActionType == "LogonSuccess" and LogonType =~ "RemoteInteractive"\n| where isnotempty(AccountName) and isnotempty(RemoteIP)\n| summarize Devices=make_set(DeviceName,100), First=min(Timestamp), Last=max(Timestamp) by AccountDomain, AccountName, RemoteIP\n| where array_length(Devices) >= 3\n| order by Last desc',
    spl: "index=YOUR_INDEX earliest=-24h latest=now EventCode=4624 Logon_Type=10\n| stats dc(host) AS devices values(host) AS targets BY TargetDomainName TargetUserName IpAddress\n| where devices>=3",
    note: "Use Windows Security events. Map host to the destination computer and verify Logon_Type, account and source fields.",
  },
];
