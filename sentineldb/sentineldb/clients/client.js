const tls = require("tls"), fs = require("fs"), readline = require("readline");
const [host, port, ca, user] = process.argv.slice(2);
let buf = Buffer.alloc(0), wake = () => {};
const sock = tls.connect({ host, port: +port, ca: fs.readFileSync(ca) });
sock.on("data", (d) => { buf = Buffer.concat([buf, d]); wake(); });
sock.on("error", (e) => { console.error(e.message); process.exit(1); });
sock.on("close", () => { console.error("mất kết nối"); process.exit(1); });

const more = () => new Promise((r) => (wake = r));
async function line() {
  let i;
  while ((i = buf.indexOf("\r\n")) < 0) await more();
  const s = buf.subarray(0, i).toString();
  buf = buf.subarray(i + 2);
  return s;
}
async function reply() {
  const h = await line();
  if (h[0] === "$") {
    const n = +h.slice(1);
    if (n < 0) return "(nil)";
    while (buf.length < n + 2) await more();
    const s = buf.subarray(0, n).toString();
    buf = buf.subarray(n + 2);
    return s;
  }
  if (h[0] === "*") {
    const out = [];
    for (let i = 0; i < +h.slice(1); i++) out.push(await reply());
    return out.join("\n");
  }
  return h;
}
function send(args) {
  sock.write(`*${args.length}\r\n` + args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join(""));
  return reply();
}
(async () => {
  const lines = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
  const r = await send(["AUTH", user, process.env.SENTINEL_LOGIN_PASSWORD || ""]);
  if (r !== "+OK") { console.error(r); process.exit(1); }
  for (let x = await lines.next(); !x.done; x = await lines.next()) {
    const args = x.value.trim().split(/\s+/);
    if (args[0]) console.log(await send(args));
  }
  process.exit(0);
})();
