// Does a caller-supplied mailbox_uuid change WHICH endpoint is called?
// fetch() resolves URLs with the WHATWG parser, which removes dot segments.
const API_BASE = "https://api.infomaniak.com/1";

function readEmailUrl(u, f, m) {
  return API_BASE + "/mail/" + u + "/folder/" + f + "/message/" + m;
}
function downloadUrl(u, f, m, a) {
  return API_BASE + "/mail/" + encodeURIComponent(u) + "/folder/" + encodeURIComponent(f) +
         "/message/" + encodeURIComponent(m) + "/attachment/" + encodeURIComponent(a);
}

const cases = [
  ["CONTROL  real uuid",          "a1b2c3d4-0000-4000-8000-000000000001"],
  ["CONTROL  primary uuid",       "a1b2c3d4-0000-4000-8000-000000000002"],
  ["ATTACK   dot segments",       "../../../../admin/v2/teams"],
  ["ATTACK   overlong dots",      "..%2f..%2f..%2f..%2fadmin/v2/teams"],
  ["ATTACK   backslashes",        "..\\..\\..\\..\\admin/v2/teams"],
];

console.log("case                        raw url (first 58)                                        RESOLVED");
console.log("-".repeat(118));
for (const c of cases) {
  const label = c[0], u = c[1];
  const raw = readEmailUrl(u, '6', '42');
  const resolved = new URL(raw).href;
  const escaped = !resolved.startsWith(API_BASE + "/mail/");
  console.log(label.padEnd(27) + raw.slice(0, 58).padEnd(59) + resolved.slice(0, 40) + (escaped ? " <<< ESCAPED" : ""));
}

console.log("\n--- the ENCODED sibling, same four inputs ---");
for (const c of cases) {
  const label = c[0], u = c[1];
  const resolved = new URL(downloadUrl(u, '6', '42', '9')).href;
  const escaped = !resolved.startsWith(API_BASE + "/mail/");
  console.log(label.padEnd(27) + (escaped ? "ESCAPED" : "stayed inside /mail/"));
}
