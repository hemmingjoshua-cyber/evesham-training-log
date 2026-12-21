// Evesham Rowing Club training log - the one server function.
// Handles logins, roles (admin / coach / rower) and all reads and writes.
// Data lives in a private Netlify Blobs store; browsers can only reach it through here.
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";
import Anthropic from "@anthropic-ai/sdk";

const ROLES = ["admin", "coach", "planner", "rower"];
const KINDS = ["erg", "weights", "bike", "run", "water", "other"];
const SQUADS = ["Senior men", "Senior women", "Masters men", "Masters women", "Juniors", "Recreational", "Coach"];
const TOKEN_DAYS = 60;
const FOCUS_CATS = ["Technique", "Power", "Strength", "Fitness", "Mobility", "Other"];
const FOCUS_UNITS = ["kg", "W", "reps", "m", "split", "s/m", "cm", "other"];

const json = (d, status = 200) =>
  new Response(JSON.stringify(d), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const fail = (msg, status = 400) => json({ error: msg }, status);

const str = (v, max) => String(v ?? "").trim().slice(0, max);
const num = (v, lo, hi) => { const n = Number(v); return Number.isFinite(n) && n >= lo && n <= hi ? n : undefined; };
const optNum = (v) => (v === null || v === undefined || v === "" ? undefined : num(v, -1e6, 1e6));
const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s);
const NK_UPLOAD_ALL = true;
const newId = () => crypto.randomBytes(9).toString("base64url");

const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString("hex");
function checkPw(pw, u) {
  const a = Buffer.from(hashPw(pw, u.salt), "hex"), b = Buffer.from(u.hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function setPw(u, pw) { u.salt = crypto.randomBytes(16).toString("hex"); u.hash = hashPw(pw, u.salt); u.pwv = (u.pwv || 0) + 1; }

async function getSecret(st) {
  let s = await st.get("secret");
  if (!s) { await st.set("secret", crypto.randomBytes(32).toString("hex"), { onlyIfNew: true }); s = await st.get("secret"); }
  return s;
}
function sign(secret, u) {
  const body = Buffer.from(JSON.stringify({ id: u.id, v: u.pwv || 0, exp: Date.now() + TOKEN_DAYS * 864e5 })).toString("base64url");
  const mac = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  return body + "." + mac;
}
function verify(secret, token) {
  const [body, mac] = String(token || "").split(".");
  if (!body || !mac) return null;
  const want = crypto.createHmac("sha256", secret).update(body).digest("base64url");
  if (want.length !== mac.length || !crypto.timingSafeEqual(Buffer.from(want), Buffer.from(mac))) return null;
  try { const p = JSON.parse(Buffer.from(body, "base64url").toString()); return p.exp > Date.now() ? p : null; } catch { return null; }
}

const pub = (u) => ({ id: u.id, username: u.username, name: u.name, squad: u.squad, role: u.role, wt: u.wt || null, wantsCoach: !!u.wantsCoach });

function cleanEntry(e) {
  e = e || {};
  const out = { id: newId(), d: isDate(e.d) ? e.d : null, k: KINDS.includes(e.k) ? e.k : null, at: Date.now() };
  if (!out.d || !out.k) return null;
  if (out.k === "erg") {
    out.m = num(e.m, 1, 100000); out.t = num(e.t, 1, 36000);
    if (!out.m || !out.t) return null;
    out.m = Math.round(out.m); out.t = Math.round(out.t * 10) / 10;
    const sp = out.t / (out.m / 500); if (sp < 50 || sp > 600) return null; // faster than 0:50/500m or slower than 10:00/500m isn't a real erg
    out.p = str(e.p, 30) || "Other";
    const r = num(e.r, 10, 60); if (r) out.r = Math.round(r);
    const hr = num(e.hr, 30, 240); if (hr) out.hr = Math.round(hr);
    const wt = num(e.wt, 30, 200); if (wt) out.wt = Math.round(wt * 10) / 10;
    if (e.past) { out.past = 1; out.at = 0; }
  } else {
    out.dur = num(e.dur, 1, 1440); if (!out.dur) return null;
    const km = num(e.km, 0.01, 1000); if (km) out.km = km;
    const rpe = num(e.rpe, 1, 10); if (rpe) out.rpe = Math.round(rpe);
  }
  const n = str(e.n, 300); if (n) out.n = n;
  return out;
}

async function readAll(st, prefix) {
  const { blobs } = await st.list({ prefix });
  const out = {};
  await Promise.all(blobs.map(async (b) => { out[b.key.slice(prefix.length)] = await st.get(b.key, { type: "json" }); }));
  return out;
}

export default async (req) => {
  if (req.method !== "POST") return fail("Use POST", 405);
  let body;
  try { body = await req.json(); } catch { return fail("Bad request"); }
  const st = getStore({ name: "erc", consistency: "strong", region: "eu-central-1" });
  const users = (await st.get("users", { type: "json" })) || { list: {} };
  const list = users.list;
  const saveUsers = () => st.setJSON("users", users);
  const byName = (n) => Object.values(list).find((u) => u.username === n);
  const secret = await getSecret(st);
  const a = body.action;

  /* ---------- no login needed ---------- */
  if (a === "status") return json({ needsSetup: Object.keys(list).length === 0 });

  if (a === "setup") {
    if (Object.keys(list).length) return fail("The club log is already set up", 403);
    const username = str(body.username, 30).toLowerCase(), name = str(body.name, 40), pw = String(body.password || "");
    if (!/^[a-z0-9._-]{3,30}$/.test(username)) return fail("Usernames are 3-30 letters, numbers, dots or dashes");
    if (pw.length < 8) return fail("Use a password of at least 8 characters");
    if (!name) return fail("Add your name");
    const u = { id: newId(), username, name, squad: SQUADS.includes(body.squad) ? body.squad : SQUADS[0], role: "admin", created: Date.now() };
    setPw(u, pw); list[u.id] = u; await saveUsers();
    return json({ token: sign(secret, u), me: pub(u) });
  }

  /* ---------- join link: people create their own account ---------- */
  const getJoin = async () => (await st.get("join", { type: "json" })) || null;
  if (a === "joinInfo") {
    const j = await getJoin();
    return json({ ok: !!(j && j.open && j.code === String(body.code || "")) });
  }
  if (a === "join") {
    const j = await getJoin();
    if (!j || !j.open || j.code !== String(body.code || "")) return fail("This sign-up link isn't working. Ask the club admin for the current link.", 403);
    const username = str(body.username, 30).toLowerCase(), name = str(body.name, 40), pw = String(body.password || "");
    if (!/^[a-z0-9._-]{3,30}$/.test(username)) return fail("Usernames are 3-30 letters, numbers, dots or dashes");
    if (byName(username)) return fail("That username is taken: try another");
    if (pw.length < 8) return fail("Use a password of at least 8 characters");
    if (!name) return fail("Add your name");
    if (Object.keys(list).length >= 300) return fail("The club log is full: ask the admin");
    const u = { id: newId(), username, name, squad: SQUADS.includes(body.squad) && body.squad !== "Coach" ? body.squad : SQUADS[0], role: "rower", created: Date.now(), joined: "link" };
    if (body.coach) { u.wantsCoach = true; u.squad = "Coach"; }
    const wt = num(body.wt, 30, 200); if (wt) u.wt = Math.round(wt * 10) / 10;
    setPw(u, pw); list[u.id] = u; await saveUsers();
    return json({ token: sign(secret, u), me: pub(u) });
  }

  if (a === "login") {
    const u = byName(str(body.username, 30).toLowerCase());
    if (!u || !checkPw(String(body.password || ""), u)) {
      await new Promise((r) => setTimeout(r, 600));
      return fail("Wrong username or password", 401);
    }
    return json({ token: sign(secret, u), me: pub(u) });
  }

  /* ---------- everything else needs a valid login ---------- */
  const tok = verify(secret, (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, ""));
  const me = tok && list[tok.id];
  if (!me || (me.pwv || 0) !== tok.v) return fail("Please log in again", 401);
  const isAdmin = me.role === "admin", isCoach = isAdmin || me.role === "coach", isPlanner = isCoach || me.role === "planner";

  const logKey = (id) => "logs/" + id, focusKey = (id) => "focus/" + id;
  // "Working on" cards: a rower edits their own; coaches and admins can edit anyone's.
  const focusOwner = () => { const uid = body.uid && body.uid !== me.id ? body.uid : me.id; return uid !== me.id && !isCoach ? null : list[uid] ? uid : null; };
  const getFocus = async (uid) => ((await st.get(focusKey(uid), { type: "json" })) || { items: [] });
  const getLogs = async (id) => ((await st.get(logKey(id), { type: "json" })) || { items: [] });

  switch (a) {
    case "state": {
      const [logs, avail, plans, focus] = await Promise.all([readAll(st, "logs/"), readAll(st, "avail/"), readAll(st, "plans/"),
        isCoach ? readAll(st, "focus/") : st.get(focusKey(me.id), { type: "json" }).then((d) => ({ [me.id]: d || { items: [] } }))]);
      for (const o of [logs, avail, plans, focus]) for (const id of Object.keys(o)) if (!list[id]) delete o[id];
      return json({ me: pub(me), members: Object.values(list).map(pub), logs, avail, plans, focus });
    }
    case "addEntry": {
      // Rowers log for themselves; coaches and admins can also log for any rower.
      const uid = body.uid && body.uid !== me.id ? body.uid : me.id;
      if (uid !== me.id && !isCoach) return fail("You can only log your own sessions", 403);
      if (!list[uid]) return fail("No such member", 404);
      const e = cleanEntry(body.entry);
      if (!e) return fail("That session is missing something");
      if (uid !== me.id) e.by = me.id;
      const doc = await getLogs(uid);
      if (doc.items.length >= 3000) return fail("That log is full: ask the admin");
      doc.items.push(e); await st.setJSON(logKey(uid), doc);
      return json({ uid, items: doc.items, entry: e });
    }
    case "addEntries": {
      // Coaches: a whole squad's results in one go (e.g. a 2k test).
      if (!isCoach) return fail("Coaches only", 403);
      const rows = Array.isArray(body.rows) ? body.rows.slice(0, 80) : [];
      const byUid = {};
      for (const r of rows) {
        if (!r || !list[r.uid]) continue;
        const e = cleanEntry({ ...r.entry, k: "erg" });
        if (!e) return fail("Check the result for " + list[r.uid].name);
        if (r.uid !== me.id) e.by = me.id;
        (byUid[r.uid] = byUid[r.uid] || []).push(e);
      }
      if (!Object.keys(byUid).length) return fail("Enter at least one result");
      const out = {};
      for (const [uid, es] of Object.entries(byUid)) {
        const doc = await getLogs(uid);
        es.forEach((e, i) => { e.at += i; doc.items.push(e); });
        await st.setJSON(logKey(uid), doc); out[uid] = doc.items;
      }
      return json({ logs: out, count: Object.values(byUid).reduce((n, es) => n + es.length, 0) });
    }
    case "deleteEntry": {
      const uid = body.uid && body.uid !== me.id ? body.uid : me.id;
      if (uid !== me.id && !isCoach) return fail("Only coaches can remove other people's sessions", 403);
      const doc = await getLogs(uid);
      doc.items = doc.items.filter((x) => x.id !== body.id);
      await st.setJSON(logKey(uid), doc);
      return json({ uid, items: doc.items });
    }
    /* ---------- coaches and admin: attendance registers ---------- */
    case "saveRegister": {
      if (!isCoach) return fail("Coaches only", 403);
      const r = body.register || {};
      if (!isDate(r.date)) return fail("Pick a date for the register");
      const id = /^[A-Za-z0-9_-]{6,20}$/.test(r.id || "") && (await st.get("registers/" + r.id)) ? r.id : newId();
      const marks = {};
      for (const [uid, m] of Object.entries(r.marks || {})) if (list[uid] && ["P", "L", "A", "E"].includes(m)) marks[uid] = m;
      if (!Object.keys(marks).length) return fail("Mark at least one person");
      const doc = { id, date: r.date, session: str(r.session, 40) || "Session", note: str(r.note, 200),
        squads: (Array.isArray(r.squads) ? r.squads : []).filter((q) => SQUADS.includes(q)), marks, by: me.id, at: Date.now() };
      await st.setJSON("registers/" + id, doc);
      return json({ register: doc });
    }
    case "deleteRegister": {
      if (!isCoach) return fail("Coaches only", 403);
      if (!/^[A-Za-z0-9_-]{6,20}$/.test(body.id || "")) return fail("No such register");
      await st.delete("registers/" + body.id);
      return json({ ok: true });
    }
    case "saveFocus": {
      const uid = focusOwner(); if (!uid) return fail("You can only change your own cards", 403);
      const it = body.item || {}, doc = await getFocus(uid);
      const title = str(it.title, 80); if (!title) return fail("Give it a title");
      const fields = { cat: FOCUS_CATS.includes(it.cat) ? it.cat : "Other", title, unit: FOCUS_UNITS.includes(it.unit) ? it.unit : "",
        target: optNum(it.target) ?? null, start: optNum(it.start) ?? null, why: str(it.why, 300) };
      let card = it.id && doc.items.find((x) => x.id === it.id);
      if (card) Object.assign(card, fields);
      else { if (doc.items.length >= 60) return fail("That's a lot of cards: archive or delete some first"); card = { id: newId(), ...fields, status: "open", by: me.id, created: Date.now(), notes: [] }; doc.items.push(card); }
      await st.setJSON(focusKey(uid), doc); return json({ uid, doc });
    }
    case "focusStatus": {
      const uid = focusOwner(); if (!uid) return fail("You can only change your own cards", 403);
      const doc = await getFocus(uid), card = doc.items.find((x) => x.id === body.id); if (!card) return fail("Card not found", 404);
      card.status = body.status === "done" ? "done" : "open"; card.doneAt = card.status === "done" ? Date.now() : null;
      await st.setJSON(focusKey(uid), doc); return json({ uid, doc });
    }
    case "deleteFocus": {
      const uid = focusOwner(); if (!uid) return fail("You can only change your own cards", 403);
      const doc = await getFocus(uid); doc.items = doc.items.filter((x) => x.id !== body.id);
      await st.setJSON(focusKey(uid), doc); return json({ uid, doc });
    }
    case "addFocusNote": {
      const uid = focusOwner(); if (!uid) return fail("You can only add to your own cards", 403);
      const doc = await getFocus(uid), card = doc.items.find((x) => x.id === body.id); if (!card) return fail("Card not found", 404);
      const text = str(body.text, 500), val = optNum(body.val);
      if (!text && val === undefined) return fail("Write an update or add a number");
      if (card.notes.length >= 300) card.notes.shift();
      card.notes.push({ id: newId(), d: isDate(body.d) ? body.d : new Date().toISOString().slice(0, 10), text, val: val ?? null, by: me.id, at: Date.now() });
      await st.setJSON(focusKey(uid), doc); return json({ uid, doc });
    }
    case "deleteFocusNote": {
      const uid = focusOwner(); if (!uid) return fail("You can only change your own cards", 403);
      const doc = await getFocus(uid), card = doc.items.find((x) => x.id === body.id); if (!card) return fail("Card not found", 404);
      const n = card.notes.find((x) => x.id === body.nid); if (!n) return json({ uid, doc });
      if (n.by !== me.id && !isCoach) return fail("You can only delete your own updates", 403);
      card.notes = card.notes.filter((x) => x.id !== body.nid);
      await st.setJSON(focusKey(uid), doc); return json({ uid, doc });
    }
    case "toggleAvail": {
      const k = String(body.key || "");
      if (!/^\d{4}-\d{2}-\d{2}:(erg|early|late|aft)$/.test(k)) return fail("Unknown session");
      const doc = (await st.get("avail/" + me.id, { type: "json" })) || { s: {} };
      if (doc.s[k]) delete doc.s[k]; else doc.s[k] = 1;
      const today = new Date().toISOString().slice(0, 10);
      for (const x of Object.keys(doc.s)) if (x.slice(0, 10) < today) delete doc.s[x];
      await st.setJSON("avail/" + me.id, doc);
      return json({ s: doc.s });
    }
    /* ---------- erg programme ---------- */
    case "savePlan": {
      if (!isPlanner) return fail("Only programme writers and coaches can publish plans", 403);
      const doc = (await st.get("plans/" + me.id, { type: "json" })) || { months: {} };
      for (const [m, days] of Object.entries(body.months || {})) {
        if (!/^\d{4}-\d{2}$/.test(m)) continue;
        const clean = {};
        for (const [d, v] of Object.entries(days || {})) if (isDate(d) && d.startsWith(m) && v && str(v.t, 80)) clean[d] = { t: str(v.t, 80), d: str(v.d, 500) };
        if (Object.keys(clean).length) doc.months[m] = { days: clean, at: Date.now() }; else delete doc.months[m];
      }
      await st.setJSON("plans/" + me.id, doc);
      return json({ plans: doc });
    }
    case "parsePlan": {
      // Reads an uploaded programme with Claude through Netlify's AI Gateway (billed as Netlify credits).
      if (!isPlanner) return fail("Only programme writers and coaches can read plans", 403);
      if (!process.env.ANTHROPIC_BASE_URL && !process.env.ANTHROPIC_API_KEY) return fail("Netlify's AI Gateway isn't switched on for this site yet");
      const content = [];
      for (const f of (Array.isArray(body.files) ? body.files.slice(0, 2) : [])) {
        const data = String(f.data || ""); if (!data || data.length > 5_500_000) return fail("That file is too big: keep it under 4 MB");
        if (f.type === "application/pdf") content.push({ type: "document", source: { type: "base64", media_type: "application/pdf", data } });
        else if (/^image\/(png|jpeg|gif|webp)$/.test(f.type)) content.push({ type: "image", source: { type: "base64", media_type: f.type, data } });
      }
      content.push({ type: "text", text: String(body.prompt || "").slice(0, 60000) });
      try {
        const client = new Anthropic();
        const msg = await client.messages.create({ model: "claude-haiku-5-5", max_tokens: 8000, messages: [{ role: "user", content }] });
        return json({ text: msg.content.filter((c) => c.type === "text").map((c) => c.text).join("") });
      } catch (e) { return fail("Claude couldn't read that plan: " + String(e.message || e).slice(0, 200), 502); }
    }
    case "readErg": {
      // Reads a photo of a Concept2 PM5 results screen with Claude (Netlify AI Gateway, billed as Netlify credits).
      if (!process.env.ANTHROPIC_BASE_URL && !process.env.ANTHROPIC_API_KEY) return fail("Netlify's AI Gateway isn't switched on for this site yet");
      const data = String(body.image || ""), type = /^image\/(png|jpeg|webp)$/.test(body.type) ? body.type : "image/jpeg";
      if (!data || data.length > 4_000_000) return fail("That photo is too big");
      const prompt = 'This is a photo of a Concept2 PM5 rowing machine monitor, normally showing a workout results screen. Read it carefully.\n' +
        'Reply with JSON only: {"ok":true,"kind":"distance"|"time"|"intervals"|"just row","metres":number,"time":"m:ss.t or h:mm:ss.t","split":"m:ss.t","rate":number|null,"hr":number|null,"watts":number|null,' +
        '"intervals":[{"time":"m:ss.t","metres":number,"split":"m:ss.t","rate":number|null}],"note":"short note if anything was unclear"}\n' +
        'Use the overall/total row (the top summary line) for metres, time, split and rate, not a single interval. "intervals" lists the rows below it when it is an interval or split view, otherwise []. ' +
        'If the photo is not a PM5 results screen or the numbers cannot be read, reply {"ok":false,"note":"why"}. Never guess digits you cannot see.';
      try {
        const client = new Anthropic();
        const msg = await client.messages.create({ model: "claude-haiku-5-5", max_tokens: 1500, messages: [{ role: "user", content: [{ type: "image", source: { type: "base64", media_type: type, data } }, { type: "text", text: prompt }] }] });
        return json({ text: msg.content.filter((c) => c.type === "text").map((c) => c.text).join("") });
      } catch (e) { return fail("Claude couldn't read that photo: " + String(e.message || e).slice(0, 200), 502); }
    }
    case "saveProfile": {
      const name = str(body.name, 40);
      if (body.wt !== undefined) me.wt = body.wt === null || body.wt === "" ? null : num(body.wt, 30, 200) ?? me.wt;
      if (body.name === undefined) { await saveUsers(); return json({ me: pub(me) }); }
      if (!name) return fail("Add your name");
      me.name = name; if (SQUADS.includes(body.squad)) me.squad = body.squad;
      await saveUsers(); return json({ me: pub(me) });
    }
    case "changePassword": {
      if (!checkPw(String(body.old || ""), me)) return fail("Your current password isn't right");
      if (String(body.password || "").length < 8) return fail("Use at least 8 characters");
      setPw(me, String(body.password)); await saveUsers();
      return json({ token: sign(secret, me) });
    }
    /* ---------- admin only ---------- */
    case "createUser": {
      if (!isAdmin) return fail("Admins only", 403);
      const username = str(body.username, 30).toLowerCase(), name = str(body.name, 40), pw = String(body.password || "");
      if (!/^[a-z0-9._-]{3,30}$/.test(username)) return fail("Usernames are 3-30 letters, numbers, dots or dashes");
      if (byName(username)) return fail("That username is taken");
      if (!name) return fail("Add their name");
      if (pw.length < 6) return fail("Starting passwords need at least 6 characters");
      const u = { id: newId(), username, name, squad: SQUADS.includes(body.squad) ? body.squad : SQUADS[0], role: ROLES.includes(body.role) ? body.role : "rower", created: Date.now() };
      setPw(u, pw); list[u.id] = u; await saveUsers();
      return json({ user: pub(u) });
    }
    case "getJoin": case "setJoin": {
      if (!isAdmin) return fail("Admins only", 403);
      let j = await st.get("join", { type: "json" });
      const fresh = () => crypto.randomBytes(8).toString("base64url").replace(/[^A-Za-z0-9]/g, "").slice(0, 10) || newId().replace(/[^A-Za-z0-9]/g, "");
      if (!j) j = { code: fresh(), open: true };
      if (a === "setJoin") { if (body.renew) j.code = fresh(); if (typeof body.open === "boolean") j.open = body.open; }
      await st.setJSON("join", j);
      return json({ join: j });
    }
    case "updateUser": {
      if (!isAdmin) return fail("Admins only", 403);
      const u = list[body.id]; if (!u) return fail("No such member", 404);
      if (body.name) u.name = str(body.name, 40) || u.name;
      if (SQUADS.includes(body.squad)) u.squad = body.squad;
      if (ROLES.includes(body.role)) {
        if (u.id === me.id && body.role !== "admin") return fail("You can't remove your own admin role");
        u.role = body.role; delete u.wantsCoach;
      }
      if (body.dismissCoach) delete u.wantsCoach;
      if (body.password) { if (String(body.password).length < 6) return fail("Passwords need at least 6 characters"); setPw(u, String(body.password)); }
      await saveUsers(); return json({ user: pub(u) });
    }
    case "nkList": case "nkGet": case "nkSave": case "nkDelete": {
      // Force data (NK SpeedCoach + EmPower Oarlock). NK_UPLOAD_ALL: everyone may upload their own; otherwise coaches only.
      const uid = body.uid && body.uid !== me.id ? body.uid : me.id;
      if (!list[uid]) return fail("No such member", 404);
      const own = uid === me.id;
      if (!isCoach && !(NK_UPLOAD_ALL && own)) return fail("Only coaches can see force data", 403);
      const ixKey = "nkidx/" + uid, sKey = (id) => "nk/" + uid + "/" + id;
      const idx = (await st.get(ixKey, { type: "json" })) || [];
      if (a === "nkList") return json({ uid, sessions: idx });
      if (a === "nkGet") {
        if (!idx.find((s) => s.id === body.id)) return fail("That session has been deleted", 404);
        const s = await st.get(sKey(body.id), { type: "json" }); if (!s) return fail("That session has been deleted", 404);
        return json({ uid, session: { ...s, uid, id: body.id } });
      }
      if (a === "nkDelete") {
        const keep = idx.filter((s) => s.id !== body.id);
        await st.delete(sKey(String(body.id || "").replace(/[^A-Za-z0-9_-]/g, "")));
        await st.setJSON(ixKey, keep); return json({ uid, sessions: keep });
      }
      // nkSave
      const s = body.session || {}, X = s.strokes || {};
      const KEYS = ["d", "t", "r", "n", "dps", "sp", "hr", "p", "c", "s", "f", "w", "fa", "wk", "fm", "pa"];
      const n = Array.isArray(X.c) ? X.c.length : 0;
      if (n < 10 || n > 25000) return fail("That file doesn't have a usable number of strokes");
      const strokes = {};
      for (const k of KEYS) {
        const a = Array.isArray(X[k]) ? X[k] : [];
        if (a.length && a.length !== n) return fail("That file looks damaged");
        strokes[k] = a.length ? a.map((v) => (typeof v === "number" && Number.isFinite(v) && Math.abs(v) < 1e6 ? Math.round(v * 100) / 100 : null)) : Array(n).fill(null);
      }
      const tx = (v, m) => String(v == null ? "" : v).slice(0, m);
      const tn = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
      const tot = s.total || {};
      const clean = { date: /^\d{4}-\d{2}-\d{2}$/.test(s.date) ? s.date : new Date().toISOString().slice(0, 10), start: tx(s.start, 40), boat: tx(s.boat, 30), seat: tx(s.seat, 6), side: tx(s.side, 20),
        sweep: !!s.sweep, oar: tx(s.oar, 10), inboard: tx(s.inboard, 10), ref: tx(s.ref, 30),
        total: { dist: tn(tot.dist), time: tn(tot.time), split: tn(tot.split), rate: tn(tot.rate), strokes: tn(tot.strokes) }, strokes, by: me.id, at: Date.now() };
      if (idx.length >= 200) return fail("That's a lot of sessions: delete some old ones first");
      const id = newId();
      await st.setJSON(sKey(id), clean);
      idx.push({ id, date: clean.date, dist: clean.total.dist, time: clean.total.time, rate: clean.total.rate, n, boat: clean.boat, side: clean.side, seat: clean.seat, ref: clean.ref, by: me.id, at: clean.at });
      await st.setJSON(ixKey, idx);
      return json({ uid, id, sessions: idx });
    }
    case "deleteUser": {
      if (!isAdmin) return fail("Admins only", 403);
      if (body.id === me.id) return fail("You can't remove yourself");
      if (!list[body.id]) return fail("No such member", 404);
      delete list[body.id]; await saveUsers();
      { const { blobs } = await st.list({ prefix: "nk/" + body.id + "/" }); await Promise.all(blobs.map((b) => st.delete(b.key))); await st.delete("nkidx/" + body.id); }
      await Promise.all([st.delete(logKey(body.id)), st.delete(focusKey(body.id)), st.delete("avail/" + body.id), st.delete("plans/" + body.id)]);
      return json({ ok: true });
    }
  }
  return fail("Unknown action");
};

export const config = { path: "/api" };
