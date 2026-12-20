// Read-only starting points for analysts. All searches are user initiated.
export const hunts = [
  {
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
];
