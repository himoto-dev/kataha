// CORRECTED: the base is mail.infomaniak.com/api, not api.infomaniak.com/1
const API_BASE = "https://mail.infomaniak.com/api";
const V1 = "https://api.infomaniak.com/1";

const cases = [
  ["CONTROL real uuid",      "a1b2c3d4-0000-4000-8000-000000000001"],
  ["ATTACK  ../..",          "../../admin/v2/teams"],
  ["ATTACK  many ../",       "../../../../../../admin/v2/teams"],
];

console.log("=== readEmail, base = mail.infomaniak.com/api ===");
for (const c of cases) {
  const raw = API_BASE + '/mail/' + c[1] + '/folder/6/message/42';
  const res = new URL(raw).href;
  console.log(c[0].padEnd(22) + res);
}

console.log("\n=== what stays on the host vs leaves /api/ ===");
for (const c of cases) {
  const res = new URL(API_BASE + '/mail/' + c[1] + '/folder/6/message/42').href;
  const onHost = res.startsWith("https://mail.infomaniak.com");
  const inApi = res.startsWith("https://mail.infomaniak.com/api/");
  console.log(c[0].padEnd(22) + (onHost ? "same host" : "LEFT HOST") + " | " + (inApi ? "inside /api/" : "outside /api/"));
}

console.log("\n=== the encoded sibling ===");
for (const c of cases) {
  const res = new URL(API_BASE + '/mail/' + encodeURIComponent(c[1]) + '/folder/6/message/42').href;
  console.log(c[0].padEnd(22) + (res.startsWith("https://mail.infomaniak.com/api/mail/") ? "inside /api/mail/" : "ESCAPED"));
}
