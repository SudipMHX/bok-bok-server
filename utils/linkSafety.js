const DANGEROUS_SCHEMES = /\b(javascript|vbscript|data):/i;
const URL_REGEX = /\bhttps?:\/\/[^\s<>"{}|\\^`[\]]+/gi;
const SHORTENER_HOSTS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'rb.gy',
  'cutt.ly',
  'ow.ly',
  'goo.gl',
]);

function isIpLiteralHost(hostname) {
  if (!hostname) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return true;
  if (hostname.startsWith('[') && hostname.endsWith(']')) return true;
  if (hostname === 'localhost') return true;
  return false;
}

/**
 * Inspects message text for dangerous schemes, spoofed userinfo URLs,
 * IP-literal hosts, punycode homograph domains, and known URL shorteners.
 */
function inspectSuspiciousLinks(text) {
  if (typeof text !== 'string') {
    return { blocked: false, flagged: false, reason: null };
  }

  if (DANGEROUS_SCHEMES.test(text)) {
    return {
      blocked: true,
      flagged: true,
      reason: 'Dangerous URI schemes (javascript:, data:, vbscript:) are not allowed.',
    };
  }

  const matches = text.match(URL_REGEX) || [];
  let flagged = false;

  for (const rawUrl of matches) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { blocked: true, flagged: true, reason: 'Malformed URL detected.' };
    }

    if (parsed.username || parsed.password) {
      return {
        blocked: true,
        flagged: true,
        reason: 'URLs containing embedded credentials (@) are blocked.',
      };
    }

    const host = parsed.hostname.toLowerCase();
    if (isIpLiteralHost(host)) {
      return {
        blocked: true,
        flagged: true,
        reason: 'Direct IP-address links are blocked for your safety.',
      };
    }

    if (host.includes('xn--')) {
      return {
        blocked: true,
        flagged: true,
        reason: 'Punycode/IDN lookalike links are blocked.',
      };
    }

    if (SHORTENER_HOSTS.has(host)) {
      flagged = true;
    }
  }

  return { blocked: false, flagged, reason: null };
}

module.exports = {
  inspectSuspiciousLinks,
};
