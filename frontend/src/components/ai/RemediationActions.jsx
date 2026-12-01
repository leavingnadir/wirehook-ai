// eslint-disable-next-line no-unused-vars
import React from "react";

export default function RemediationActions({ firewallRules }) {
  if (!firewallRules) return null;
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div className="bg-slate-900 text-slate-100 p-4 rounded-lg font-mono text-xs">
        <span className="text-emerald-400 font-bold block mb-2">Linux iptables Block Rules</span>
        <pre className="overflow-x-auto">{(firewallRules.iptables || []).join("\n")}</pre>
      </div>
      <div className="bg-slate-900 text-slate-100 p-4 rounded-lg font-mono text-xs">
        <span className="text-sky-400 font-bold block mb-2">Cisco IOS ACL Block Rules</span>
        <pre className="overflow-x-auto">{(firewallRules.cisco_acl || []).join("\n")}</pre>
      </div>
    </div>
  );
}