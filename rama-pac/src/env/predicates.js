// Cranelift and Pulley install these before the PAC with default snapshot
// limits. Winch calls the Rust predicates directly. Keep these
// four pure helpers in sync with predicate.rs. DNS, time and other host
// services always go through PacEnv and its per-request budget.
// Capture intrinsics before the PAC can replace them. Keep conversion,
// oversized strings and UTF-16 edge cases on the original host path.
(function (domainIs, plain, levels, local) {
    "use strict";
    const indexOf = "".indexOf.call.bind("".indexOf);
    const code = "".charCodeAt.call.bind("".charCodeAt);
    function fold(c) {
        return c >= 65 && c <= 90 ? c + 32 : c;
    }
    function shortString(value) {
        return typeof value === "string" && value.length <= 255;
    }

    // Only IPv6 literals can be IP addresses without a dot.
    isPlainHostName = function isPlainHostName(host) {
        if (!shortString(host)) return plain(host);
        if (indexOf(host, ".") !== -1) return false;
        return indexOf(host, ":") === -1 || plain(host);
    };

    dnsDomainLevels = function dnsDomainLevels(host) {
        if (!shortString(host)) return levels(host);
        let count = 0;
        for (let i = indexOf(host, "."); i !== -1; i = indexOf(host, ".", i + 1)) ++count;
        return count;
    };

    localHostOrDomainIs = function localHostOrDomainIs(host, domain) {
        if (!shortString(host) || !shortString(domain)) return local(host, domain);
        if (host.length > domain.length ||
            (host.length < domain.length && code(domain, host.length) !== 46)) return false;
        for (let i = 0; i < host.length; ++i) {
            const a = code(host, i), b = code(domain, i);
            if (a > 127 || b > 127) return local(host, domain);
            if (a !== b && fold(a) !== fold(b)) return false;
        }
        return true;
    };

    // Reject only impossible suffixes. The host still handles possible
    // matches, trailing dots, conversions and oversized strings. UTF-8
    // conversion replaces each unpaired surrogate with one UTF-16 unit,
    // so a matching suffix must fit and start at this code-unit offset.
    // If both first units are non-ASCII, let Rust compare the encoded bytes.
    const swap = Object.create(null);
    for (let i = 65; i <= 90; ++i) {
        const a = String.fromCharCode(i), b = String.fromCharCode(i + 32);
        swap[a] = b;
        swap[b] = a;
    }
    dnsDomainIs = function dnsDomainIs(host, domain) {
        if (typeof host === "string" && typeof domain === "string") {
            const d = domain.length, h = host.length;
            if (d && d <= 255 && domain[d - 1] !== ".") {
                if (d > h) return false;
                if (h <= 255 && host[h - 1] !== ".") {
                    const a = host[h - d], b = domain[0];
                    // A leading dot must match literally, even if the
                    // adjacent code unit would need UTF-8 replacement.
                    if (b === "." && a !== ".") return false;
                    if (a !== b && (a <= "\x7f" || b <= "\x7f") && swap[a] !== b) {
                        return false;
                    }
                }
            }
        }
        return domainIs(host, domain);
    };
})(dnsDomainIs, isPlainHostName, dnsDomainLevels, localHostOrDomainIs);
