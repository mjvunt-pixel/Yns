// YNS Client code server. Runs on Cloudflare Workers.
// Needs: a D1 database bound as DB, and a secret called ADMIN_PASSWORD (12 characters or more).
const LETTERS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const no = (error, status = 200) => json({ ok: false, error }, status);

function random(n) {
  let s = "";
  while (s.length < n) for (const b of crypto.getRandomValues(new Uint8Array(32))) if (b < 248 && s.length < n) s += LETTERS[b % 31];
  return s;
}
const newCode = () => random(12).replace(/(.{4})(?=.)/g, "$1-");
const cleanCode = s => String(s ?? "").toUpperCase().replace(/[^A-Z0-9]/g, "").replace(/(.{4})(?=.)/g, "$1-");
async function hash(s) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("");
}

// the page sends it percent-encoded, because headers can't carry every character
function password(req) { try { return decodeURIComponent(req.headers.get("x-password") ?? ""); } catch { return ""; } }

let ready;
const setup = db => ready ??= db.batch([
  db.prepare("CREATE TABLE IF NOT EXISTS codes (id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, label TEXT NOT NULL, max INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1)"),
  db.prepare("CREATE TABLE IF NOT EXISTS users (code_id INTEGER NOT NULL, uuid TEXT NOT NULL, name TEXT NOT NULL, token TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY (code_id, uuid))"),
  db.prepare("CREATE TABLE IF NOT EXISTS team (uuid TEXT PRIMARY KEY, name TEXT NOT NULL, friends TEXT NOT NULL, x INTEGER, y INTEGER, z INTEGER, world TEXT, server TEXT, at INTEGER NOT NULL)"),
  db.prepare("CREATE TABLE IF NOT EXISTS tries (ip TEXT NOT NULL, at INTEGER NOT NULL)"),
  db.prepare("CREATE TABLE IF NOT EXISTS waypoints (id INTEGER PRIMARY KEY, uuid TEXT NOT NULL, name TEXT NOT NULL, x INTEGER NOT NULL, y INTEGER NOT NULL, z INTEGER NOT NULL, world TEXT NOT NULL DEFAULT 'overworld', color INTEGER NOT NULL DEFAULT 16777215, at INTEGER NOT NULL)"),
])
  // added later: whether people on a code may use the cheats page. Servers from before that get the new column here.
  .then(() => db.prepare("ALTER TABLE codes ADD COLUMN cheats INTEGER NOT NULL DEFAULT 0").run().catch(e => { if (!/duplicate column/i.test(String(e?.message) + String(e?.cause?.message))) throw e; }))
  .catch(e => { ready = undefined; throw e; });

// 15 wrong guesses in 10 minutes and that address has to wait
async function blocked(db, ip) {
  const since = Date.now() - 600000;
  return (await db.prepare("SELECT COUNT(*) AS n FROM tries WHERE ip = ? AND at > ?").bind(ip, since).first()).n >= 15;
}
const wrong = (db, ip) => db.batch([
  db.prepare("DELETE FROM tries WHERE at < ?").bind(Date.now() - 600000),
  db.prepare("INSERT INTO tries VALUES (?, ?)").bind(ip, Date.now()),
]);

async function redeem(db, b, ip) {
  const uuid = String(b.uuid ?? "").toLowerCase(), name = String(b.name ?? "");
  if (!/^[0-9a-f-]{36}$/.test(uuid) || !/^\w{1,16}$/.test(name)) return no("Something is wrong with this account.");
  if (await blocked(db, ip)) return no("Too many tries. Wait 10 minutes.");
  const c = await db.prepare("SELECT * FROM codes WHERE code = ?").bind(cleanCode(b.code)).first();
  if (!c || !c.active) { await wrong(db, ip); return no("That code doesn't work."); }
  const token = random(40), t = await hash(token), now = Date.now();
  // one statement, so two people can't grab the last spot at the same moment
  const r = await db.prepare(`INSERT INTO users SELECT ?1, ?2, ?3, ?4, ?5
    WHERE EXISTS (SELECT 1 FROM users WHERE code_id = ?1 AND uuid = ?2) OR (SELECT COUNT(*) FROM users WHERE code_id = ?1) < ?6
    ON CONFLICT (code_id, uuid) DO UPDATE SET name = excluded.name, token = excluded.token, seen = excluded.seen`).bind(c.id, uuid, name, t, now, c.max).run();
  return r.meta.changes ? json({ ok: true, token, cheats: !!c.cheats }) : no("That code has already been used.");
}
async function check(db, b) {
  const uuid = String(b.uuid ?? "").toLowerCase(), t = await hash(String(b.token ?? ""));
  const r = await db.prepare("UPDATE users SET seen = ? WHERE uuid = ? AND token = ? AND (code_id = 0 OR code_id IN (SELECT id FROM codes WHERE active = 1))").bind(Date.now(), uuid, t).run();
  const c = await db.prepare("SELECT codes.cheats FROM users JOIN codes ON codes.id = users.code_id WHERE users.uuid = ? AND users.token = ? AND codes.active = 1").bind(uuid, t).first();
  return json({ ok: r.meta.changes > 0, cheats: !!c?.cheats });
}

// friends see each other only when both have added the other and both are sharing right now
async function team(db, b) {
  const uuid = String(b.uuid ?? "").toLowerCase();
  const me = await db.prepare("SELECT name FROM users WHERE uuid = ? AND token = ? AND (code_id = 0 OR code_id IN (SELECT id FROM codes WHERE active = 1))").bind(uuid, await hash(String(b.token ?? ""))).first();
  if (!me) return no("Your code needs to be entered again.");
  // the first account to use a name keeps it, so nobody can pose as someone's friend
  const first = await db.prepare("SELECT uuid FROM users WHERE name = ? COLLATE NOCASE ORDER BY rowid LIMIT 1").bind(me.name).first();
  if (first.uuid !== uuid) return no("Another account already uses this name.");
  const friends = (Array.isArray(b.friends) ? b.friends : []).slice(0, 20).map(f => String(f).toLowerCase()).filter(f => /^\w{1,16}$/.test(f));
  const n = v => Math.max(-3e7, Math.min(3e7, Math.trunc(Number(v)) || 0)), now = Date.now();
  await db.prepare("INSERT OR REPLACE INTO team VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(uuid, me.name, JSON.stringify(friends), n(b.x), n(b.y), n(b.z), String(b.world ?? "").slice(0, 40), String(b.server ?? "").slice(0, 24), now).run();
  // waypoint actions
  if (b.wp === "add") {
    const wpName = String(b.wpName ?? "").slice(0, 20), wpX = Math.trunc(Number(b.wpX) || 0), wpY = Math.trunc(Number(b.wpY) || 0), wpZ = Math.trunc(Number(b.wpZ) || 0);
    const wpWorld = String(b.wpWorld ?? "overworld").slice(0, 40), wpColor = Math.max(0, Math.min(16777215, Math.trunc(Number(b.wpColor)) || 16777215));
    const count = (await db.prepare("SELECT COUNT(*) AS n FROM waypoints WHERE uuid = ?").bind(uuid).first()).n;
    if (count >= 50) return no("You can only have 50 waypoints.");
    if (!wpName.trim()) return no("Give the waypoint a name.");
    await db.prepare("INSERT INTO waypoints (uuid, name, x, y, z, world, color, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(uuid, wpName.trim(), wpX, wpY, wpZ, wpWorld, wpColor, now).run();
  }
  if (b.wp === "delete") {
    await db.prepare("DELETE FROM waypoints WHERE id = ? AND uuid = ?").bind(Number(b.wpId) || 0, uuid).run();
  }
  // get own waypoints
  const myWaypoints = (await db.prepare("SELECT id, name, x, y, z, world, color FROM waypoints WHERE uuid = ?").bind(uuid).all()).results;
  if (!friends.length) return json({ ok: true, friends: [], waypoints: myWaypoints, teamWaypoints: [] });
  const r = await db.prepare(`SELECT name, friends, x, y, z, world, server FROM team WHERE at > ? AND uuid <> ? AND lower(name) IN (${friends.map(() => "?").join(",")})`).bind(now - 15000, uuid, ...friends).all();
  const mutualFriends = r.results.filter(f => JSON.parse(f.friends).includes(me.name.toLowerCase()));
  // get waypoints from mutual friends
  const mutualUuids = [];
  for (const mf of mutualFriends) {
    const row = await db.prepare("SELECT uuid FROM team WHERE name = ?").bind(mf.name).first();
    if (row) mutualUuids.push(row.uuid);
  }
  let teamWaypoints = [];
  if (mutualUuids.length) {
    const wp = await db.prepare(`SELECT w.name, w.x, w.y, w.z, w.world, w.color, t.name AS owner FROM waypoints w JOIN team t ON t.uuid = w.uuid WHERE w.uuid IN (${mutualUuids.map(() => "?").join(",")})`).bind(...mutualUuids).all();
    teamWaypoints = wp.results;
  }
  return json({ ok: true, friends: mutualFriends.map(({ friends: _, ...f }) => f), waypoints: myWaypoints, teamWaypoints });
}

async function register(db, b) {
  const uuid = String(b.uuid ?? "").toLowerCase(), name = String(b.name ?? "");
  if (!/^[0-9a-f-]{36}$/.test(uuid) || !/^\w{1,16}$/.test(name)) return no("Bad request.", 400);
  const existing = await db.prepare("SELECT token_hash FROM users WHERE uuid = ? AND code_id = 0").bind(uuid).first();
  if (existing) {
    const token = random(40);
    await db.prepare("UPDATE users SET token_hash = ?, seen = ? WHERE uuid = ? AND code_id = 0").bind(await hash(token), Date.now(), uuid).run();
    return json({ ok: true, token });
  }
  const token = random(40);
  await db.prepare("INSERT INTO users VALUES (0, ?, ?, ?, ?)").bind(uuid, name, await hash(token), Date.now()).run();
  return json({ ok: true, token });
}

async function admin(db, b) {
  const id = Number(b.id) || 0;
  switch (b.action) {
    case "create": {
      const max = Math.max(1, Math.min(1000, Math.floor(Number(b.max)) || 1));
      await db.prepare("INSERT INTO codes (code, label, max) VALUES (?, ?, ?)").bind(newCode(), String(b.label ?? "").slice(0, 40), max).run(); break;
    }
    case "reset": await db.batch([db.prepare("DELETE FROM users WHERE code_id = ?").bind(id), db.prepare("UPDATE codes SET code = ?, active = 1 WHERE id = ?").bind(newCode(), id)]); break;
    case "toggle": await db.prepare("UPDATE codes SET active = 1 - active WHERE id = ?").bind(id).run(); break;
    case "cheats": await db.prepare("UPDATE codes SET cheats = 1 - cheats WHERE id = ?").bind(id).run(); break;
    case "delete": await db.batch([db.prepare("DELETE FROM users WHERE code_id = ?").bind(id), db.prepare("DELETE FROM codes WHERE id = ?").bind(id)]); break;
    case "kick": await db.prepare("DELETE FROM users WHERE code_id = ? AND uuid = ?").bind(id, String(b.uuid)).run(); break;
    case "list": break;
    case "me": {
      const uuid = String(b.uuid ?? "").toLowerCase(), name = String(b.name ?? "");
      if (!/^[0-9a-f-]{36}$/.test(uuid) || !/^\w{1,16}$/.test(name)) return no("Something is wrong with this account.", 400);
      const token = random(40);
      await db.prepare("INSERT OR REPLACE INTO users VALUES (0, ?, ?, ?, ?)").bind(uuid, name, await hash(token), Date.now()).run();
      return json({ ok: true, token });
    }
    default: return no("Unknown action.", 400);
  }
  const [c, u] = await db.batch([db.prepare("SELECT * FROM codes ORDER BY id DESC"), db.prepare("SELECT code_id, uuid, name, seen FROM users ORDER BY name")]);
  return json({ ok: true, codes: c.results.map(k => ({ ...k, users: u.results.filter(x => x.code_id === k.id) })) });
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname, ip = req.headers.get("cf-connecting-ip") ?? "local";
    if (req.method === "GET" && path === "/") return new Response(PAGE, { headers: { "content-type": "text/html; charset=utf-8", "x-frame-options": "DENY", "referrer-policy": "no-referrer" } });
    if (req.method !== "POST") return no("Not found.", 404);
    if (!env.DB) return no("Setup isn't finished: add a D1 database binding called DB.", 500);
    if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length < 12) return no("Setup isn't finished: add a secret called ADMIN_PASSWORD with 12 characters or more.", 500);
    try {
      await setup(env.DB);
      const b = await req.json().catch(() => null);
      if (!b || typeof b !== "object") return no("Bad request.", 400);
      if (path === "/api/redeem") return await redeem(env.DB, b, ip);
      if (path === "/api/check") return await check(env.DB, b);
      if (path === "/api/team") return await team(env.DB, b);
      if (path === "/api/register") return await register(env.DB, b);
      if (path === "/api/admin") {
        if (await blocked(env.DB, ip)) return no("Too many tries. Wait 10 minutes.", 429);
        if (await hash(password(req)) !== await hash(env.ADMIN_PASSWORD)) { await wrong(env.DB, ip); return no("Wrong password.", 401); }
        return await admin(env.DB, b);
      }
      return no("Not found.", 404);
    } catch (e) { console.error(e); return no("The code server had a problem. Try again.", 500); }
  },
};

const PAGE = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>YNS Client codes</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#131118;color:#f4f2f8;font:15px/1.5 system-ui,sans-serif}main{max-width:820px;margin:0 auto;padding:32px 20px 80px}
body:before{content:"";display:block;height:3px;background:linear-gradient(90deg,#6a4dff,#c22bd6)}
h1{font-size:28px;margin:0 0 20px}h2{font-size:20px;margin:24px 0 12px}p{color:#b7b2c0}form{display:flex;gap:10px;flex-wrap:wrap;align-items:end;margin-bottom:24px}label{display:grid;gap:5px;font-size:13px;color:#b7b2c0;flex:1 1 180px}label.n{flex:0 0 130px}
input{font:inherit;color:#fff;background:#211e28;border:1px solid #45404f;border-radius:8px;padding:9px 12px;width:100%}
button{font:inherit;color:#fff;background:#2b2734;border:1px solid #45404f;border-radius:8px;padding:8px 14px;cursor:pointer}button:hover{background:#37323f}button.main{background:linear-gradient(90deg,#6a4dff,#c22bd6);border:0;padding:10px 18px;font-weight:600}
:focus-visible{outline:2px solid #a694ff;outline-offset:2px}
.card{background:#1b1822;border:1px solid #37323f;border-radius:10px;padding:16px;margin-bottom:12px}.card.off{opacity:.6}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.code{font:600 20px ui-monospace,Consolas,monospace;letter-spacing:.04em;margin-right:auto}.meta{color:#b7b2c0;margin:4px 0 12px}ul{list-style:none;margin:12px 0 0;padding:0}li{display:flex;gap:10px;align-items:center;border-top:1px solid #37323f;padding:8px 0}li span{color:#b7b2c0;margin-right:auto}li button{padding:3px 10px;font-size:13px}
#msg{min-height:24px;color:#ff8f82}[hidden]{display:none!important}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:4px;flex-shrink:0}.dot.on{background:#4cff82;box-shadow:0 0 6px #4cff82}.dot.off{background:#555}
.active-panel{background:linear-gradient(135deg,#1b1822,#211e30);border:1px solid #37323f;border-radius:10px;padding:16px;margin-bottom:20px}
.active-panel .count{font-size:32px;font-weight:700;background:linear-gradient(90deg,#4cff82,#22ddaa);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.active-grid{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}.active-tag{background:#211e28;border:1px solid #37323f;border-radius:8px;padding:5px 12px;font-size:13px;display:flex;align-items:center;gap:6px}
.active-tag .code-label{font-size:11px;color:#b7b2c0;margin-left:4px}
</style><main><h1>YNS Client codes</h1><div id="msg" role="status"></div>
<form id="login"><label>Password<input id="pw" type="password" autocomplete="current-password" required></label><button class="main">Sign in</button></form>
<section id="app" hidden><div id="active"></div><form id="make"><label>Who is it for?<input id="label" maxlength="40" placeholder="A name or note"></label><label class="n">How many people<input id="max" type="number" min="1" max="1000" value="1" required></label><button class="main">Make a code</button></form><h2>Codes</h2><div id="list"></div></section></main>
<script>
const $=i=>document.getElementById(i);let pw=sessionStorage.pw||"";
const el=(t,c,s)=>{const e=document.createElement(t);if(c)e.className=c;if(s!=null)e.textContent=s;return e};
const btn=(s,f)=>{const b=el("button","",s);b.type="button";b.onclick=f;return b};
async function send(b){$("msg").textContent="";try{const r=await fetch("/api/admin",{method:"POST",headers:{"content-type":"application/json","x-password":encodeURIComponent(pw)},body:JSON.stringify(b)}),j=await r.json();
if(!j.ok){$("msg").textContent=j.error;if(r.status===401){delete sessionStorage.pw;show(false)}return}sessionStorage.pw=pw;show(true);draw(j.codes)}catch(e){$("msg").textContent="Couldn't reach the server. Try again."}}
function show(on){$("login").hidden=on;$("app").hidden=!on}
function ago(ts){const s=Math.floor((Date.now()-ts)/1000);if(s<60)return "just now";if(s<3600)return Math.floor(s/60)+"m ago";if(s<86400)return Math.floor(s/3600)+"h ago";return Math.floor(s/86400)+"d ago"}
function isOnline(ts){return Date.now()-ts<900000}
function draw(codes){const l=$("list"),a=$("active");l.replaceChildren();a.replaceChildren();
const allUsers=[];for(const c of codes)for(const u of c.users)allUsers.push({...u,codeLabel:c.label||c.code,codeActive:c.active,cheats:c.cheats});
const online=allUsers.filter(u=>isOnline(u.seen));
const panel=el("div","active-panel");const h=el("div","row");const cnt=el("div","count",String(online.length));
h.append(cnt,el("span","",online.length===1?" player online":" players online"));panel.append(h);
if(online.length){const g=el("div","active-grid");for(const u of online.sort((a,b)=>b.seen-a.seen)){const t=el("div","active-tag");const d=el("span","dot on");t.append(d,el("b","",u.name),el("span","code-label",u.codeLabel));g.append(t)}panel.append(g)}
const total=allUsers.length;const meta=el("div","meta",total+" total users · "+online.length+" online now");panel.append(meta);a.append(panel);
if(!codes.length)l.append(el("p","","No codes yet. Make your first one above."));
for(const c of codes){const d=el("div","card"+(c.active?"":" off")),r=el("div","row"),copy=btn("Copy",async()=>{await navigator.clipboard.writeText(c.code);copy.textContent="Copied"});
const onlineCount=c.users.filter(u=>isOnline(u.seen)).length;
r.append(el("div","code",c.code),copy,btn("Reset",()=>confirm("Reset this code? You get a new code, and everyone using the old one is locked out.")&&send({action:"reset",id:c.id})),btn(c.active?"Whitelist: on":"Whitelist: off",()=>send({action:"toggle",id:c.id})),btn(c.cheats?"Cheats: on":"Cheats: off",()=>send({action:"cheats",id:c.id})),btn("Delete",()=>confirm("Delete this code? Everyone using it is locked out.")&&send({action:"delete",id:c.id})));
d.append(r,el("div","meta",(c.label||"No note")+" · "+c.users.length+" of "+c.max+" used"+(c.active?"":" · turned off")+(onlineCount?" · "+onlineCount+" online":"")));
if(c.users.length){const u=el("ul");for(const p of c.users.sort((a,b)=>b.seen-a.seen)){const i=el("li");const dot=el("span","dot "+(isOnline(p.seen)?"on":"off"));i.append(dot,el("b","",p.name),el("span","",ago(p.seen)),btn("Remove",()=>confirm("Remove "+p.name+"? They can use the code again unless you reset it.")&&send({action:"kick",id:c.id,uuid:p.uuid})));u.append(i)}d.append(u)}l.append(d)}}
$("login").onsubmit=e=>{e.preventDefault();pw=$("pw").value;send({action:"list"})};
$("make").onsubmit=e=>{e.preventDefault();send({action:"create",label:$("label").value.trim(),max:$("max").value});$("label").value="";$("max").value=1};
if(pw)send({action:"list"});
</script></html>`;
