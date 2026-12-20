// Only validated literals enter queries. Never evaluate feed content.
export function build(i) {
  const value = i.ioc_value,
    type = i.ioc_type;
  if (/^(md5|sha1|sha256)_hash$/.test(type)) {
    const field = type.split("_")[0].toUpperCase();
    if (
      !/^[a-f0-9]+$/i.test(value) ||
      value.length !== { MD5: 32, SHA1: 40, SHA256: 64 }[field]
    )
      return;
    return [
      "DeviceFileEvents",
      field + ' =~ "' + value + '"',
      'file_hash="' + value + '"',
      "FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine",
      "Check the file path, signer and parent process. Pivot to DeviceProcessEvents to confirm execution. A file event alone does not establish execution. Hash coverage varies.",
    ];
  }
  let kql, spl, guide;
  if (type === "ip:port") {
    const m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(value);
    if (
      !m ||
      m[1].split(".").some((o) => +o > 255) ||
      +m[2] < 1 ||
      +m[2] > 65535
    )
      return;
    kql = 'RemoteIP == "' + m[1] + '" and RemotePort == ' + Number(m[2]);
    spl = 'dest_ip="' + m[1] + '" dest_port=' + Number(m[2]);
    guide =
      "Check connection outcome, initiating process and repeat intervals. Confirm IP ownership at event time and rule out shared hosting.";
  } else if (type === "domain" || type === "url") {
    let host = value.toLowerCase();
    if (type === "url") {
      let u;
      try {
        u = new URL(value);
      } catch {
        return;
      }
      if (!["http:", "https:"].includes(u.protocol)) return;
      host = u.hostname;
    }
    host = host.replace(/\.$/, "");
    if (
      host.length > 253 ||
      !host
        .split(".")
        .every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))
    )
      return;
    if (/^\d+(\.\d+){3}$/.test(host)) {
      kql = 'RemoteIP == "' + host + '"';
      spl = 'dest_ip="' + host + '"';
    } else {
      kql =
        'isnotempty(RemoteUrl)\n| extend HostName = tostring(parse_url(iff(RemoteUrl contains "://", RemoteUrl, strcat("https://", RemoteUrl))).Host)\n| where HostName =~ "' +
        host +
        '" or HostName endswith ".' +
        host +
        '"';
      spl =
        '(dest_dns="' +
        host +
        '" OR dest_dns="*.' +
        host +
        '" OR query="' +
        host +
        '" OR query="*.' +
        host +
        '")';
    }
    guide =
      (type === "url"
        ? "Host pivot only. Verify the original path in proxy logs. "
        : "Includes subdomains. ") +
      "Compare DNS events with actual connections, inspect the initiating process and check for legitimate business use.";
  } else return;
  return [
    "DeviceNetworkEvents",
    kql,
    spl,
    "RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine",
    guide,
  ];
}
