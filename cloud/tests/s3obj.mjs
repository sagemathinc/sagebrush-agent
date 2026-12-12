// (tests) Read, write, list and delete a test volume's locator objects (sbx/ only) on DEV R2, as a storage provider
// could: so a test can damage, swap or remove them. SigV4 with the DEV credential file (SBCLOUD_CREDS, never
// printed). Refuses volumes whose names aren't a test's, and anything outside sbx/.
//   node s3obj.mjs list <volume> <prefix under sbx/>      (one key per line, relative to vols/<volume>/)
//   node s3obj.mjs get|put|del <volume> <key under sbx/> [file]
import https from "node:https";
import crypto from "node:crypto";
import fs from "node:fs";

const [op, vol, key, file] = process.argv.slice(2);
if (!/^(cf-|lx-|bench-|e2e-)[A-Za-z0-9_.-]+$/.test(vol ?? "") || !String(key ?? "").startsWith("sbx/") || String(key).includes("..")) {
  console.error("refused: test volumes and sbx/ only");
  process.exit(2);
}
const creds = Object.fromEntries(fs.readFileSync(process.env.SBCLOUD_CREDS, "utf8").split("\n")
  .map((l) => l.match(/^\s*([^=:]+?)\s*[=:]\s*(.*?)\s*$/)).filter(Boolean).map((m) => [m[1], m[2].replace(/^["']+|["']+$/g, "")]));
const bucket = process.env.SBCLOUD_BUCKET;
const host = creds.s3_endpoint.replace(/^https?:\/\//, "").replace(/\/$/, "");
const hmac = (k, s) => crypto.createHmac("sha256", k).update(s).digest();
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const enc = (p) => p.split("/").map(encodeURIComponent).join("/");
function req(method, path, query, body) {
  const amz = new Date().toISOString().replace(/[:-]|\.\d{3}/g, ""), day = amz.slice(0, 8);
  const payload = sha(body ?? "");
  const headers = { host, "x-amz-content-sha256": payload, "x-amz-date": amz };
  const names = Object.keys(headers).sort();
  const q = Object.keys(query).sort().map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(query[k])}`).join("&");
  const canon = [method, path, q, ...names.map((n) => `${n}:${headers[n]}`), "", names.join(";"), payload].join("\n");
  const scope = `${day}/auto/s3/aws4_request`;
  let k = hmac("AWS4" + creds.secret_access_key, day);
  for (const p of ["auto", "s3", "aws4_request"]) k = hmac(k, p);
  const sig = crypto.createHmac("sha256", k).update(["AWS4-HMAC-SHA256", amz, scope, sha(canon)].join("\n")).digest("hex");
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${creds.access_key_id}/${scope}, SignedHeaders=${names.join(";")}, Signature=${sig}`;
  if (body) headers["content-length"] = body.length;
  return new Promise((resolve, reject) => {
    const r = https.request({ method, host, path: path + (q ? "?" + q : ""), headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    });
    r.on("error", reject);
    r.end(body);
  });
}
const full = `vols/${vol}/${key}`;
if (op === "list") {
  const r = await req("GET", "/" + enc(bucket), { "list-type": "2", prefix: full });
  for (const m of r.body.toString().matchAll(/<Key>([^<]+)<\/Key>/g)) console.log(m[1].slice(`vols/${vol}/`.length));
} else if (op === "get") {
  const r = await req("GET", "/" + enc(bucket + "/" + full), {});
  if (r.status !== 200) process.exit(1);
  fs.writeFileSync(file, r.body);
} else if (op === "put") {
  const r = await req("PUT", "/" + enc(bucket + "/" + full), {}, fs.readFileSync(file));
  process.exit(r.status === 200 ? 0 : 1);
} else if (op === "del") {
  const r = await req("DELETE", "/" + enc(bucket + "/" + full), {});
  process.exit(r.status === 204 || r.status === 200 ? 0 : 1);
} else process.exit(2);
