import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const COOKIE = "teacher_session";
const MAX_AGE = 8 * 60 * 60;
const DEFAULT_DATA = {
  students: { "1": [], "2": [], "3": [] },
  announcements: [],
  links: { "1": {}, "2": {}, "3": {} },
  books: { "1": null, "2": null, "3": null }
};
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers }
});
function sign(value, secret) { return crypto.createHmac("sha256", secret).update(value).digest("base64url"); }
function validSession(request, secret) {
  const raw = request.headers.get("cookie") || "";
  const token = raw.split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="))?.slice(COOKIE.length + 1);
  if (!token) return false;
  const [payload, signature] = token.split(".");
  if (!payload || !signature) return false;
  const expected = sign(payload, secret), a = Buffer.from(signature), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try { return JSON.parse(Buffer.from(payload, "base64url").toString()).exp > Date.now(); } catch { return false; }
}
function safeData(input) {
  if (!input || typeof input !== "object") throw new Error("Invalid data");
  const clean = structuredClone(DEFAULT_DATA);
  for (const g of ["1", "2", "3"]) {
    clean.students[g] = Array.isArray(input.students?.[g]) ? input.students[g].slice(0, 150).map(x => String(x).slice(0, 100)) : [];
    for (const section of ["discover", "padlet", "tests", "evaluate", "enrich"]) {
      const items = input.links?.[g]?.[section];
      clean.links[g][section] = Array.isArray(items) ? items.slice(0, 100).map(item => {
        const url = new URL(String(item.url));
        if (!["https:", "http:"].includes(url.protocol)) throw new Error("Invalid URL");
        return { title: String(item.title || "").slice(0, 120), url: url.href };
      }) : [];
    }
    const book = input.books?.[g];
    if (book && book.type === "url") {
      const url = new URL(String(book.url));
      if (!["https:", "http:"].includes(url.protocol)) throw new Error("Invalid book URL");
      clean.books[g] = { type: "url", title: String(book.title || "الكتاب الإلكتروني").slice(0, 120), url: url.href };
    } else if (book && book.type === "file") {
      clean.books[g] = { type: "file", title: String(book.title || "الكتاب الإلكتروني").slice(0, 120) };
    }
  }
  clean.announcements = Array.isArray(input.announcements) ? input.announcements.slice(-100).map(x => String(x).slice(0, 300)) : [];
  return clean;
}

function readEnv(name) {
  // Netlify Functions supports Netlify.env; process.env is a safe compatibility fallback.
  try {
    const value = globalThis.Netlify?.env?.get?.(name);
    if (value) return value;
  } catch {}
  return process.env[name];
}

export default async (request) => {
  const password = readEnv("TEACHER_PASSWORD");
  const secret = readEnv("SESSION_SECRET");
  const store = getStore("digital-skills-platform");
  const updatedAt = new Date().toISOString();
  const url = new URL(request.url);
  const bookGrade = url.searchParams.get("book");
  const cookieClear = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;

  if (request.method === "GET" && bookGrade && ["1", "2", "3"].includes(bookGrade)) {
    const meta = await store.get(`book-${bookGrade}-meta`, { type: "json" });
    if (!meta) return new Response("الكتاب غير متاح", { status: 404 });
    const bytes = await store.get(`book-${bookGrade}`, { type: "arrayBuffer" });
    if (!bytes) return new Response("الكتاب غير متاح", { status: 404 });
    return new Response(bytes, { headers: { "Content-Type": "application/pdf", "Content-Disposition": `inline; filename="book-grade-${bookGrade}.pdf"`, "Cache-Control": "public, max-age=60", "X-Content-Type-Options": "nosniff" } });
  }
  if (request.method === "GET") {
    const data = await store.get("content", { type: "json" }) || DEFAULT_DATA;
    data.books ||= { "1": null, "2": null, "3": null };
    for (const g of ["1", "2", "3"]) {
      const meta = await store.get(`book-${g}-meta`, { type: "json" });
      if (meta) data.books[g] = { type: "file", title: meta.title || "الكتاب الإلكتروني" };
    }
    const challenges = await store.get("challenges", { type: "json" }) || [];
    const attempts = await store.get("challenge-attempts", { type: "json" }) || [];
    const publicChallenges = challenges.filter(c => c.active).map(({ correct, explanation, ...c }) => c);
    const leaderboards = { "1": [], "2": [], "3": [] };
    for (const grade of ["1", "2", "3"]) {
      const totals = new Map();
      for (const a of attempts.filter(x => x.grade === grade)) {
        const key = `${a.nameKey}|${a.classKey}`;
        const prior = totals.get(key) || { name: a.name, className: a.className, points: 0 };
        prior.points += a.points;
        totals.set(key, prior);
      }
      leaderboards[grade] = [...totals.values()].sort((a,b) => b.points-a.points || a.name.localeCompare(b.name, "ar")).slice(0, 10);
    }
    const response = { data, updatedAt: await store.get("updated-at") || null, challenges: publicChallenges, leaderboards };
    if (url.searchParams.get("admin") === "1" && secret && validSession(request, secret)) response.adminChallenges = challenges;
    return json(response);
  }
  let body = {};
  if (request.method === "POST" && (request.headers.get("content-type") || "").includes("application/json")) {
    try { body = await request.json(); } catch {}
  }
  if (request.method === "POST" && body.action === "login") {
    if (!password || !secret) return json({ error: "Server setup is incomplete. Add TEACHER_PASSWORD and SESSION_SECRET with Functions scope, then redeploy." }, 503);
    const supplied = String(body.password || ""), a = Buffer.from(supplied), b = Buffer.from(password);
    const match = a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!match) return json({ error: "Invalid password." }, 401);
    const payload = Buffer.from(JSON.stringify({ exp: Date.now() + MAX_AGE * 1000 })).toString("base64url");
    const token = `${payload}.${sign(payload, secret)}`;
    return json({ ok: true }, 200, { "Set-Cookie": `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${MAX_AGE}` });
  }
  if (request.method === "POST" && body.action === "logout") return json({ ok: true }, 200, { "Set-Cookie": cookieClear });

  if (request.method === "POST" && body.action === "createChallenge") {
    if (!secret || !validSession(request, secret)) return json({ error: "يلزم دخول المعلمة." }, 401);
    const question = String(body.question || "").trim().slice(0, 500);
    const options = Array.isArray(body.options) ? body.options.map(x => String(x || "").trim().slice(0, 180)).filter(Boolean).slice(0, 4) : [];
    const correct = Number(body.correct), grade = String(body.grade || ""), explanation = String(body.explanation || "").trim().slice(0, 500);
    if (!question || options.length < 2 || !Number.isInteger(correct) || correct < 0 || correct >= options.length || !["1","2","3"].includes(grade) || !explanation) return json({ error: "بيانات التحدي غير مكتملة." }, 400);
    const challenges = await store.get("challenges", { type: "json" }) || [];
    const challenge = { id: crypto.randomUUID(), question, options, correct, grade, gradeLabel: ({"1":"الأول المتوسط","2":"الثاني المتوسط","3":"الثالث المتوسط"})[grade], explanation, active: true, createdAt: updatedAt };
    challenges.push(challenge);
    await store.setJSON("challenges", challenges);
    return json({ ok: true, id: challenge.id });
  }
  if (request.method === "POST" && body.action === "closeChallenge") {
    if (!secret || !validSession(request, secret)) return json({ error: "يلزم دخول المعلمة." }, 401);
    const challenges = await store.get("challenges", { type: "json" }) || [];
    const challenge = challenges.find(c => c.id === String(body.challengeId || ""));
    if (!challenge) return json({ error: "التحدي غير موجود." }, 404);
    challenge.active = false;
    await store.setJSON("challenges", challenges);
    return json({ ok: true });
  }
  if (request.method === "POST" && body.action === "resetLeaderboards") {
    if (!secret || !validSession(request, secret)) return json({ error: "يلزم دخول المعلمة." }, 401);
    const grade = String(body.grade || "all");
    if (!["1", "2", "3", "all"].includes(grade)) return json({ error: "اختيار الصف غير صالح." }, 400);
    const attempts = await store.get("challenge-attempts", { type: "json" }) || [];
    const remaining = grade === "all" ? [] : attempts.filter(a => a.grade !== grade);
    await store.setJSON("challenge-attempts", remaining);
    await store.set("updated-at", updatedAt);
    return json({ ok: true, removed: attempts.length - remaining.length, grade, updatedAt });
  }
  if (request.method === "POST" && body.action === "submitAttempt") {
    const challengeId = String(body.challengeId || ""), grade = String(body.grade || "");
    const name = String(body.name || "").trim().replace(/\s+/g, " ").slice(0, 80);
    const className = String(body.className || "").trim().replace(/\s+/g, " ").slice(0, 30);
    const answer = Number(body.answer);
    if (!name || !className || !["1","2","3"].includes(grade) || !Number.isInteger(answer)) return json({ error: "أدخلي الاسم والصف والفصل واختاري إجابة." }, 400);
    const normalize = value => value.normalize("NFKC").toLowerCase().replace(/[\u064B-\u065F\u0670\u0640]/g, "").replace(/\s+/g, " ").trim();
    const challenges = await store.get("challenges", { type: "json" }) || [];
    const challenge = challenges.find(c => c.id === challengeId && c.active && c.grade === grade);
    if (!challenge) return json({ error: "هذا التحدي غير متاح حاليًا." }, 404);
    if (answer < 0 || answer >= challenge.options.length) return json({ error: "الإجابة المحددة غير صالحة." }, 400);
    const nameKey = normalize(name), classKey = normalize(className);
    const attempts = await store.get("challenge-attempts", { type: "json" }) || [];
    if (attempts.some(a => a.challengeId === challengeId && a.grade === grade && a.nameKey === nameKey && a.classKey === classKey)) return json({ error: "سبق لكِ المشاركة في هذا التحدي بهذه البيانات." }, 409);
    const correct = answer === challenge.correct;
    attempts.push({ challengeId, grade, name, className, nameKey, classKey, points: correct ? 1 : 0, createdAt: updatedAt });
    await store.setJSON("challenge-attempts", attempts);
    return json({ ok: true, correct, explanation: challenge.explanation, points: correct ? 1 : 0 });
  }

  if (request.method === "POST" && (request.headers.get("content-type") || "").includes("multipart/form-data")) {
    if (!secret) return json({ error: "Server setup is incomplete. Add SESSION_SECRET with Functions scope, then redeploy." }, 503);
    if (!validSession(request, secret)) return json({ error: "Unauthorized." }, 401);
    const form = await request.formData();
    const grade = String(form.get("grade") || "");
    const title = String(form.get("title") || "الكتاب الإلكتروني").trim().slice(0, 120);
    const file = form.get("file");
    if (!["1", "2", "3"].includes(grade) || !(file instanceof File)) return json({ error: "بيانات الملف غير مكتملة." }, 400);
    if (file.size > 4 * 1024 * 1024) return json({ error: "حجم الملف يتجاوز 4 ميجابايت." }, 400);
    if (file.type !== "application/pdf" || !file.name.toLowerCase().endsWith(".pdf")) return json({ error: "ارفعي ملف PDF فقط." }, 400);
    const bytes = await file.arrayBuffer();
    if (new TextDecoder().decode(bytes.slice(0, 5)) !== "%PDF-") return json({ error: "الملف المحدد ليس ملف PDF صالحًا." }, 400);
    await store.set(`book-${grade}`, bytes, { metadata: { contentType: "application/pdf" } });
    await store.setJSON(`book-${grade}-meta`, { title, updatedAt });
    await store.set("updated-at", updatedAt);
    return json({ ok: true, updatedAt });
  }
  if (request.method === "DELETE" && bookGrade && ["1", "2", "3"].includes(bookGrade)) {
    if (!secret) return json({ error: "Server setup is incomplete. Add SESSION_SECRET with Functions scope, then redeploy." }, 503);
    if (!validSession(request, secret)) return json({ error: "Unauthorized." }, 401);
    await store.delete(`book-${bookGrade}`);
    await store.delete(`book-${bookGrade}-meta`);
    await store.set("updated-at", updatedAt);
    return json({ ok: true, updatedAt });
  }
  if (request.method === "PUT") {
    if (!secret) return json({ error: "Server setup is incomplete. Add SESSION_SECRET with Functions scope, then redeploy." }, 503);
    if (!validSession(request, secret)) return json({ error: "Unauthorized." }, 401);
    try {
      const payload = await request.json();
      const clean = safeData(payload.data);
      await store.setJSON("content", clean);
      await store.set("updated-at", updatedAt);
      return json({ ok: true, updatedAt });
    } catch { return json({ error: "Invalid content." }, 400); }
  }
  return json({ error: "Method not allowed." }, 405, { Allow: "GET, POST, PUT, DELETE" });
};
