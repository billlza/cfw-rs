import { t } from "./i18n.js";

const REASONS = {
  timeout: "Timed out", connection_failed: "Connection failed", request_failed: "Request failed",
  http_refused: "The endpoint refused the request", invalid_response: "Invalid response",
  wrong_address_family: "The endpoint returned a different IP family", response_too_large: "Response exceeded the limit",
  unsupported_encoding: "Unsupported response encoding", client_unavailable: "HTTPS client unavailable",
  cancelled: "Cancelled", runtime_changed: "The network configuration changed. Run the check again.",
  engine_transition_in_progress: "Wait for the engine to finish changing mode.",
  diagnostics_busy: "A diagnostic is already running", lookup_cooldown: "Wait before another IP lookup (one per minute).",
  provider_rate_limited: "The IP provider refused further lookups. Try again tomorrow.",
  dns_provider_failed: "The DNS test provider returned an error", no_resolvers_observed: "No resolver was observed; the test is inconclusive.",
  no_udp_candidate: "No public UDP candidate was observed; this does not prove protection.",
  webrtc_failed: "WebRTC could not complete the probe", node_selection_unavailable: "The current node selection could not be verified",
  clock_unavailable: "The system clock is unavailable",
  network_observation_unavailable: "The network path could not be verified.",
};

export function diagnosticFailure(reason) {
  return Object.hasOwn(REASONS, reason) ? t(REASONS[reason]) : t("The diagnostic could not be completed");
}

export function httpVerdict(status) {
  if (status >= 200 && status < 300) return { tone: "ok", label: t("HTTP reachable") };
  if (status >= 300 && status < 400) return { tone: "neutral", label: t("Redirect returned") };
  if (status === 401) return { tone: "neutral", label: t("Authentication required") };
  if (status === 403) return { tone: "attention", label: t("Access refused or challenged") };
  if (status === 429) return { tone: "attention", label: t("Rate limited") };
  return { tone: "attention", label: t("HTTP error") };
}

// Compare IPv6 literals in canonical form, including those with a dotted IPv4 tail.
export function normalizedIp(value) {
  if (typeof value !== "string") return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/u.test(value)) {
    const parts = value.split(".");
    return parts.every((part) => Number(part) <= 255 && String(Number(part)) === part) ? parts.join(".") : null;
  }
  if (!value.includes(":") || value.length > 45 || /[^0-9a-f:.]/iu.test(value)) return null;
  try {
    return new URL(`http://[${value}]/`).hostname.slice(1, -1);
  } catch (error) {
    if (error instanceof TypeError) return null;
    throw error;
  }
}

// The mode and switch determine the expected route policy for this check.
export function expectsStunRefusal({ protection, tunnelActive, mode }) {
  return protection === true && tunnelActive === true && (mode === "Rule" || mode === "Global");
}

export function udpComparison(addresses, report, gatheringComplete = true) {
  const references = [report?.ipv4, report?.ipv6].filter((item) => item?.status === "observed").map((item) => normalizedIp(item.value));
  const comparable = addresses.map(normalizedIp).filter((ip) => ip && references.some((ref) => ref && ref.includes(":") === ip.includes(":")));
  if (!comparable.length) return "unconfirmed";
  if (comparable.some((ip) => !references.includes(ip))) return "different";
  if (comparable.length !== addresses.length) return "unconfirmed";
  return gatheringComplete ? "matched" : "partial";
}
