// Display only saved routing policy. No controller status, credential values,
// server addresses or subscription URLs are part of this view.

/// The group that lists the nodes of a profile without groups. The name is
/// its identity; the Proxies page shows it translated.
export const CONFIGURED_NODES_GROUP = "Configured nodes";

export function savedProfilePolicy(profile) {
  if (!profile || typeof profile.id !== "string" || typeof profile.body !== "string") {
    throw new TypeError("saved profile response is invalid");
  }
  const document = JSON.parse(profile.body);
  if (!Array.isArray(document.outbounds) || document.outbounds.length === 0) {
    throw new TypeError("saved profile has no outbound policy");
  }
  const labels = new Map((document.providers?.proxies ?? []).flatMap((provider) =>
    provider.members.map((member) => [member.tag, `${member.name} · ${provider.name}`])));
  const nodes = new Map(document.outbounds.map((outbound) => {
    if (typeof outbound.tag !== "string" || typeof outbound.type !== "string") {
      throw new TypeError("saved outbound is invalid");
    }
    return [outbound.tag, { name: outbound.tag, label: labels.get(outbound.tag) ?? outbound.tag, kind: outbound.type, udp: outbound.type !== "http" && outbound.network !== "tcp", delay: null }];
  }));
  const groups = document.outbounds.filter(({ type, hidden }) => !hidden && ["selector", "urltest", "fallback", "loadbalance"].includes(type)).map((outbound) => {
    if (!Array.isArray(outbound.outbounds) || outbound.outbounds.length === 0) {
      throw new TypeError("saved group has no members");
    }
    return {
      name: outbound.tag,
      type: {selector: "Selector", urltest: "URLTest", fallback: "Fallback", loadbalance: "LoadBalance"}[outbound.type],
      now: outbound.type !== "selector" ? null : profile.proxy_selections?.[outbound.tag] ?? outbound.default ?? outbound.outbounds[0],
      options: outbound.outbounds.map((name) => {
        const node = nodes.get(name);
        if (!node) throw new TypeError("saved selector member is missing");
        return node;
      }),
    };
  });
  if (profile.app_selector != null) {
    groups.unshift(appSelectorGroup(profile.app_selector, nodes, profile.proxy_selections));
  }
  // A nested selector inherits its chosen member's transport capabilities.
  // An automatic group's current route is unknown while the engine is off.
  const byName = new Map(groups.map((group) => [group.name, group]));
  for (const group of groups) {
    if (!nodes.has(group.name)) continue;
    let member = group;
    const visited = new Set();
    while (member && !visited.has(member.name)) {
      visited.add(member.name);
      if (!byName.has(member.now)) break;
      member = byName.get(member.now);
    }
    const leaf = member.now && !byName.has(member.now) ? nodes.get(member.now) : null;
    nodes.get(group.name).udp = leaf?.udp ?? null;
  }
  if (groups.length === 0) {
    groups.push({ name: CONFIGURED_NODES_GROUP, type: "List", now: document.route?.final ?? document.outbounds[0].tag, options: [...nodes.values()] });
  }
  const rules = (document.route?.rules ?? []).map((rule, index) => ({
    index: String(index + 1),
    type: { geo_ip: "GEOIP", geo_site: "GEOSITE" }[rule.type] ?? rule.type.replaceAll("_", "-").toUpperCase(),
    payload: rule.value,
    proxy: rule.outbound,
    hits: "—",
  }));
  if (document.route?.final) {
    rules.push({ index: String(rules.length + 1), type: "MATCH", payload: "", proxy: document.route.final, hits: "—" });
  }
  const geoipCountries = [...new Set(rules.filter((rule) => rule.type === "GEOIP" && rule.payload !== "LAN").map((rule) => rule.payload))];
  return { profileId: profile.id, name: profile.name, groups, rules, geoipCountries, nodeLabels: Object.fromEntries(labels) };
}

// The selector the running core puts in front of a profile that names no final
// route. It is not part of the saved document, so the profile response carries
// it; offering it here lets a node be chosen while the core is off.
function appSelectorGroup(selector, nodes, selections) {
  if (typeof selector?.tag !== "string" || typeof selector.default !== "string"
    || !Array.isArray(selector.members) || !selector.members.includes(selector.default)) {
    throw new TypeError("saved app selector is invalid");
  }
  return {
    name: selector.tag,
    type: "Selector",
    now: selections?.[selector.tag] ?? selector.default,
    options: selector.members.map((name) => {
      const node = nodes.get(name);
      if (!node) throw new TypeError("saved app selector member is missing");
      return node;
    }),
  };
}
