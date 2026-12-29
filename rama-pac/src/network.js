// Match only IP literals. No DNS requests or nonstandard PAC helpers.
function literalIP(host) {
  var cut, parts, hex, i, j;
  var s = host;
  if (s.charAt(0) === "[") {
    if (s.slice(-1) !== "]" || s.indexOf(":") < 0) return "";
    s = s.slice(1, -1);
  }
  if (s.indexOf(".") >= 0) {
    cut = s.lastIndexOf(":") + 1;
    parts = s.slice(cut).split(".");
    hex = "";
    if (parts.length !== 4) return "";
    for (i = 0; i < 4; i++) {
      if (!/^(0|[1-9]\d{0,2})$/.test(parts[i]) || +parts[i] > 255) return "";
      hex += ("0" + (+parts[i]).toString(16)).slice(-2);
    }
    if (!cut) return hex;
    s = s.slice(0, cut) + hex.slice(0, 4) + ":" + hex.slice(4);
  }
  var sides = s.split("::"),
    left = sides[0] ? sides[0].split(":") : [];
  var right = sides[1] ? sides[1].split(":") : [];
  if (sides.length > 2 || (sides.length === 2 && left.length + right.length >= 8)) return "";
  if (sides.length === 2) while (left.length + right.length < 8) left.push("0");
  var words = left.concat(right),
    result = "";
  if (words.length !== 8) return "";
  for (j = 0; j < 8; j++) {
    if (!/^[a-f0-9]{1,4}$/.test(words[j])) return "";
    result += ("000" + words[j]).slice(-4);
  }
  return result;
}
function inNetwork(ip, network, bits) {
  var n = Math.floor(bits / 4),
    shift = 4 - (bits % 4);
  return (
    ip.length === network.length &&
    ip.slice(0, n) === network.slice(0, n) &&
    (shift === 4 || parseInt(ip[n], 16) >> shift === parseInt(network[n], 16) >> shift)
  );
}
