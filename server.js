const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 5000;
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

const SEED_FILE = path.join(__dirname, "data", "seed.json");
const DATA_FILE = process.env.DATA_FILE
  ? path.resolve(process.env.DATA_FILE)
  : path.join(__dirname, "data", "portfolio.json");

const allowedOrigins = (process.env.CORS_ORIGIN || "*")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const adminUsername = process.env.ADMIN_USERNAME || "phil";
const adminPassword = process.env.ADMIN_PASSWORD || "";
const tokenSecret =
  process.env.ADMIN_TOKEN_SECRET ||
  (adminPassword
    ? crypto.createHash("sha256").update(`portfolio-admin:${adminPassword}`).digest("hex")
    : crypto.randomBytes(32).toString("hex"));

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.json({ limit: "100kb" }));
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes("*") || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error("Origin not allowed by CORS"));
    },
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

function ensureDataFile() {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  if (!fs.existsSync(DATA_FILE)) {
    const seed = fs.existsSync(SEED_FILE)
      ? fs.readFileSync(SEED_FILE, "utf8")
      : JSON.stringify({
          meta: { version: 3 },
          profile: {},
          stats: [],
          skills: [],
          qualifications: [],
          experience: [],
          certifications: [],
          languages: [],
          referees: [],
          projects: [],
          messages: [],
        });
    fs.writeFileSync(DATA_FILE, seed, "utf8");
  }
}

function readStore() {
  ensureDataFile();
  const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  return {
    meta: parsed.meta || { version: 3, updatedAt: new Date().toISOString() },
    profile: parsed.profile || {},
    stats: Array.isArray(parsed.stats) ? parsed.stats : [],
    skills: Array.isArray(parsed.skills) ? parsed.skills : [],
    qualifications: Array.isArray(parsed.qualifications) ? parsed.qualifications : [],
    experience: Array.isArray(parsed.experience) ? parsed.experience : [],
    certifications: Array.isArray(parsed.certifications) ? parsed.certifications : [],
    languages: Array.isArray(parsed.languages) ? parsed.languages : [],
    referees: Array.isArray(parsed.referees) ? parsed.referees : [],
    projects: Array.isArray(parsed.projects) ? parsed.projects : [],
    messages: Array.isArray(parsed.messages) ? parsed.messages : [],
  };
}

let store = readStore();

function saveStore() {
  store.meta = { ...(store.meta || {}), updatedAt: new Date().toISOString() };
  const tmpFile = `${DATA_FILE}.${process.pid}.tmp`;
  const serialized = JSON.stringify(store, null, 2);
  fs.writeFileSync(tmpFile, serialized, "utf8");
  try {
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (error) {
    fs.writeFileSync(DATA_FILE, serialized, "utf8");
    try {
      fs.unlinkSync(tmpFile);
    } catch (_) {
      /* temp file already gone */
    }
  }
}

function clean(value, max = 240) {
  if (typeof value !== "string") return "";
  return value.replace(/\0/g, "").trim().slice(0, max);
}

function isEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
}

function normalizeUrl(value, max = 500) {
  const raw = clean(value, max);
  if (!raw) return "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url.toString();
  } catch (_) {
    return null;
  }
}

function secureCompare(a, b) {
  const left = crypto.createHash("sha256").update(String(a)).digest();
  const right = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(left, right);
}

function signToken(username) {
  const payload = Buffer.from(
    JSON.stringify({ sub: username, exp: Date.now() + TOKEN_TTL_MS })
  ).toString("base64url");
  const signature = crypto.createHmac("sha256", tokenSecret).update(payload).digest("base64url");
  return `${payload}.${signature}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const [payload, signature] = token.split(".");
  if (!payload || !signature) return null;
  const expected = crypto.createHmac("sha256", tokenSecret).update(payload).digest("base64url");
  if (!secureCompare(signature, expected)) return null;
  try {
    const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!decoded.exp || decoded.exp < Date.now()) return null;
    return decoded;
  } catch (_) {
    return null;
  }
}

function createRateLimiter({ windowMs, max, message }) {
  const hits = new Map();
  return function rateLimit(req, res, next) {
    const now = Date.now();
    const key = req.ip || req.socket.remoteAddress || "unknown";
    const recent = (hits.get(key) || []).filter((stamp) => now - stamp < windowMs);
    if (recent.length >= max) {
      res.setHeader("Retry-After", String(Math.ceil((windowMs - (now - recent[0])) / 1000)));
      return res.status(429).json({ error: message });
    }
    recent.push(now);
    hits.set(key, recent);
    if (hits.size > 5000) {
      for (const [entryKey, stamps] of hits) {
        if (!stamps.length || now - stamps[stamps.length - 1] > windowMs) hits.delete(entryKey);
      }
    }
    return next();
  };
}

const loginLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 12,
  message: "Too many sign-in attempts. Please wait a few minutes and try again.",
});
const contactLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 8,
  message: "Too many messages sent. Please wait a few minutes and try again.",
});

function asyncHandler(handler) {
  return function wrapped(req, res, next) {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  const session = verifyToken(token);
  if (!session) {
    return res.status(401).json({ error: "Your session is missing or has expired. Please sign in again." });
  }
  req.admin = session;
  return next();
}

function sortedProjects() {
  return [...store.projects].sort((a, b) => {
    const orderDiff = (Number(a.order) || 0) - (Number(b.order) || 0);
    if (orderDiff !== 0) return orderDiff;
    return new Date(b.updatedAt || 0) - new Date(a.updatedAt || 0);
  });
}

function validateProject(input, existing = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "Project payload must be an object." };
  }

  const title = clean(input.title ?? existing.title, 120);
  if (title.length < 2) return { error: "Project title is required (at least 2 characters)." };

  const description = clean(input.description ?? existing.description, 2000);
  const category = clean(input.category ?? existing.category, 40) || "Project";
  const year = clean(input.year ?? existing.year, 12) || String(new Date().getFullYear());
  const emoji = clean(input.emoji ?? existing.emoji, 16) || "✦";

  let tags = input.tags ?? existing.tags ?? [];
  if (typeof tags === "string") tags = tags.split(",");
  if (!Array.isArray(tags)) return { error: "Tags must be a list or comma-separated text." };
  const seenTags = new Set();
  tags = tags
    .map((tag) => clean(tag, 30))
    .filter((tag) => {
      const key = tag.toLowerCase();
      if (!tag || seenTags.has(key)) return false;
      seenTags.add(key);
      return true;
    })
    .slice(0, 12);

  const liveRaw = input.liveUrl !== undefined ? input.liveUrl : existing.liveUrl;
  const codeRaw = input.codeUrl !== undefined ? input.codeUrl : existing.codeUrl;
  const liveUrl = normalizeUrl(liveRaw || "");
  const codeUrl = normalizeUrl(codeRaw || "");
  if (liveUrl === null) return { error: "Live URL must start with http:// or https://." };
  if (codeUrl === null) return { error: "Source code URL must start with http:// or https://." };

  const accentRaw = clean(input.accent ?? existing.accent, 7);
  const accent = /^#[0-9a-fA-F]{6}$/.test(accentRaw) ? accentRaw : existing.accent || "#FF5C35";
  const featured = input.featured !== undefined ? Boolean(input.featured) : Boolean(existing.featured);
  const parsedOrder = Number(input.order);
  const order = Number.isFinite(parsedOrder) ? parsedOrder : Number(existing.order) || store.projects.length + 1;

  return {
    value: { title, description, tags, category, year, emoji, accent, liveUrl, codeUrl, featured, order },
  };
}

function normalizeOrder(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function normalizeStringList(value, maxItems, maxLength) {
  let list = value;
  if (typeof list === "string") list = list.split(/\r?\n/);
  if (!Array.isArray(list)) return [];
  return list
    .map((item) => clean(item, maxLength))
    .filter(Boolean)
    .slice(0, maxItems);
}

function validateQualification(input, existing = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "Qualification payload must be an object." };
  }
  const title = clean(input.title ?? existing.title, 160);
  if (title.length < 2) return { error: "Qualification title is required (at least 2 characters)." };
  return {
    value: {
      title,
      institution: clean(input.institution ?? existing.institution, 200),
      year: clean(input.year ?? existing.year, 60),
      status: clean(input.status ?? existing.status, 30) || "Completed",
      description: clean(input.description ?? existing.description, 600),
      focus: clean(input.focus ?? existing.focus, 400),
      order: normalizeOrder(input.order ?? existing.order, store.qualifications.length + 1),
    },
  };
}

function validateExperience(input, existing = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "Experience payload must be an object." };
  }
  const role = clean(input.role ?? existing.role, 160);
  if (role.length < 2) return { error: "Role title is required (at least 2 characters)." };
  const urlRaw = input.url !== undefined ? input.url : existing.url;
  const url = normalizeUrl(urlRaw || "", 300);
  if (url === null) return { error: "Link must start with http:// or https://." };
  return {
    value: {
      role,
      organization: clean(input.organization ?? existing.organization, 180),
      location: clean(input.location ?? existing.location, 120),
      period: clean(input.period ?? existing.period, 60),
      url,
      description: clean(input.description ?? existing.description, 800),
      bullets: normalizeStringList(input.bullets !== undefined ? input.bullets : existing.bullets, 8, 240),
      order: normalizeOrder(input.order ?? existing.order, store.experience.length + 1),
    },
  };
}

function validateCertification(input, existing = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "Certification payload must be an object." };
  }
  const name = clean(input.name ?? existing.name, 160);
  if (name.length < 2) return { error: "Certification name is required (at least 2 characters)." };
  return {
    value: {
      name,
      issuer: clean(input.issuer ?? existing.issuer, 160),
      year: clean(input.year ?? existing.year, 40),
      order: normalizeOrder(input.order ?? existing.order, store.certifications.length + 1),
    },
  };
}

function validateLanguage(input, existing = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "Language payload must be an object." };
  }
  const name = clean(input.name ?? existing.name, 60);
  if (name.length < 2) return { error: "Language name is required (at least 2 characters)." };
  return {
    value: {
      name,
      level: clean(input.level ?? existing.level, 80),
      order: normalizeOrder(input.order ?? existing.order, store.languages.length + 1),
    },
  };
}

function validateReferee(input, existing = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "Referee payload must be an object." };
  }
  const name = clean(input.name ?? existing.name, 120);
  if (name.length < 2) return { error: "Referee name is required (at least 2 characters)." };
  const email = clean(input.email ?? existing.email, 160);
  if (email && !isEmail(email)) return { error: "Referee email must be a valid email address." };
  return {
    value: {
      name,
      title: clean(input.title ?? existing.title, 160),
      organization: clean(input.organization ?? existing.organization, 160),
      email,
      phone: clean(input.phone ?? existing.phone, 40),
      order: normalizeOrder(input.order ?? existing.order, store.referees.length + 1),
    },
  };
}

const COLLECTIONS = {
  qualifications: { prefix: "qual", max: 40, validate: validateQualification },
  experience: { prefix: "exp", max: 30, validate: validateExperience },
  certifications: { prefix: "cert", max: 40, validate: validateCertification },
  languages: { prefix: "lang", max: 20, validate: validateLanguage },
  referees: { prefix: "ref", max: 20, validate: validateReferee },
};

function sortedItems(items) {
  return items
    .map((item, index) => ({ item, index }))
    .sort((a, b) => {
      const diff = (Number(a.item.order) || 0) - (Number(b.item.order) || 0);
      if (diff !== 0) return diff;
      return a.index - b.index;
    })
    .map((entry) => entry.item);
}

function validateSkills(input) {
  const rawList = Array.isArray(input) ? input : input && Array.isArray(input.skills) ? input.skills : null;
  if (!rawList) return { error: "Skills payload must contain a skills list." };
  if (rawList.length > 8) return { error: "Keep skills to 8 groups or fewer." };
  const seenIds = new Set();
  const skills = [];
  for (let index = 0; index < rawList.length; index += 1) {
    const group = rawList[index];
    if (!group || typeof group !== "object" || Array.isArray(group)) {
      return { error: `Skill group ${index + 1} must be an object.` };
    }
    const title = clean(group.title, 80);
    if (title.length < 2) return { error: `Skill group ${index + 1} needs a title (at least 2 characters).` };
    let id =
      clean(group.id, 40)
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, "-")
        .replace(/^-+|-+$/g, "") || `group-${index + 1}`;
    while (seenIds.has(id)) id = `${id}-${index + 1}`;
    seenIds.add(id);

    const rawItems = Array.isArray(group.items) ? group.items : [];
    const items = [];
    for (let itemIndex = 0; itemIndex < rawItems.length; itemIndex += 1) {
      const item = rawItems[itemIndex];
      if (!item || typeof item !== "object") continue;
      const name = clean(item.name, 60);
      if (!name) continue;
      const scoreRaw = Number(item.score);
      const score = Number.isFinite(scoreRaw) ? Math.min(100, Math.max(0, Math.round(scoreRaw))) : 70;
      items.push({ name, level: clean(item.level, 30) || "Proficient", score });
    }
    if (!items.length) return { error: `Skill group “${title}” needs at least one skill.` };
    if (items.length > 24) return { error: `Skill group “${title}” can have at most 24 skills.` };

    skills.push({
      id,
      number: String(index + 1).padStart(2, "0"),
      title,
      tagline: clean(group.tagline, 120),
      description: clean(group.description, 400),
      items,
    });
  }
  if (!skills.length) return { error: "Add at least one skill group." };
  return { value: skills };
}

function validateStats(input) {
  const rawList = Array.isArray(input) ? input : input && Array.isArray(input.stats) ? input.stats : null;
  if (!rawList) return { error: "Stats payload must contain a stats list." };
  if (!rawList.length) return { error: "Add at least one stat." };
  if (rawList.length > 8) return { error: "Keep stats to 8 counters or fewer." };
  const stats = [];
  for (let index = 0; index < rawList.length; index += 1) {
    const stat = rawList[index];
    if (!stat || typeof stat !== "object") return { error: `Stat ${index + 1} must be an object.` };
    const value = clean(stat.value, 12);
    const label = clean(stat.label, 40);
    if (!value || !label) return { error: `Stat ${index + 1} needs both a value and a label.` };
    stats.push({ value, label });
  }
  return { value: stats };
}

const PROFILE_FIELDS = {
  name: 120,
  shortName: 60,
  initials: 4,
  role: 180,
  roleShort: 100,
  location: 120,
  institution: 160,
  email: 160,
  phone: 40,
  phoneAlt: 40,
  whatsapp: 240,
  github: 300,
  twitter: 300,
  linkedin: 300,
  availability: 160,
  heroTagline: 200,
  heroSummary: 700,
  aboutLead: 260,
  aboutBody: 900,
  aboutBodySecondary: 900,
  careerGoal: 400,
};

const URL_PROFILE_FIELDS = new Set(["github", "twitter", "linkedin"]);

const CONTACT_TO_EMAIL = clean(process.env.CONTACT_TO_EMAIL || "philemonandrewjackson618@gmail.com", 160);
const CONTACT_FROM_EMAIL = clean(process.env.CONTACT_FROM_EMAIL || "Portfolio <onboarding@resend.dev>", 200);
const RESEND_API_KEY = clean(process.env.RESEND_API_KEY || "", 200);
const FORM_SUBMIT_ENDPOINT = clean(
  process.env.FORM_SUBMIT_ENDPOINT || `https://formsubmit.co/ajax/${CONTACT_TO_EMAIL}`,
  300
);
const WHATSAPP_NOTIFY_NUMBER = normalizePhoneDigits(process.env.WHATSAPP_NUMBER || "0623067300");
const CALLMEBOT_API_KEY = clean(process.env.CALLMEBOT_API_KEY || "", 200);
const CALLMEBOT_ENDPOINT = clean(process.env.CALLMEBOT_ENDPOINT || "https://api.callmebot.com/whatsapp.php", 300);
const WHATSAPP_WEBHOOK_URL = clean(process.env.WHATSAPP_WEBHOOK_URL || "", 300);
const NOTIFY_TIMEOUT_MS = Math.max(1000, Number(process.env.NOTIFY_TIMEOUT_MS) || 8000);
const CONTACT_NOTIFICATIONS = !/^(off|false|0|no)$/i.test(clean(process.env.CONTACT_NOTIFICATIONS || "on", 12));

function normalizePhoneDigits(value, defaultCountry = "255") {
  let digits = String(value || "").replace(/\D/g, "");
  if (!digits) return "";
  if (digits.startsWith("00")) digits = digits.slice(2);
  if (digits.startsWith("0")) digits = defaultCountry + digits.slice(1);
  return digits;
}

function emailProviderName() {
  if (!CONTACT_NOTIFICATIONS) return "disabled";
  if (RESEND_API_KEY) return "resend";
  if (FORM_SUBMIT_ENDPOINT) return "formsubmit";
  return "disabled";
}

function whatsappProviderName() {
  if (!CONTACT_NOTIFICATIONS) return "disabled";
  if (CALLMEBOT_API_KEY && WHATSAPP_NOTIFY_NUMBER) return "callmebot";
  if (WHATSAPP_WEBHOOK_URL) return "webhook";
  return "link-only";
}

function contactNotificationText(entry) {
  return [
    `New portfolio enquiry from ${entry.name}`,
    `Email: ${entry.email}`,
    entry.phone ? `Phone: ${entry.phone}` : "",
    `Subject: ${entry.subject}`,
    "",
    entry.message,
  ]
    .filter(Boolean)
    .join("\n");
}

async function fetchWithTimeout(url, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), NOTIFY_TIMEOUT_MS);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function sendEmailNotification(entry) {
  if (!CONTACT_NOTIFICATIONS) return "skipped";
  const text = contactNotificationText(entry);
  try {
    if (RESEND_API_KEY) {
      const response = await fetchWithTimeout("https://api.resend.com/emails", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${RESEND_API_KEY}` },
        body: JSON.stringify({
          from: CONTACT_FROM_EMAIL,
          to: [CONTACT_TO_EMAIL],
          reply_to: entry.email,
          subject: `Portfolio enquiry — ${entry.subject}`,
          text,
        }),
      });
      return response.ok ? "sent" : "failed";
    }
    if (FORM_SUBMIT_ENDPOINT) {
      const response = await fetchWithTimeout(FORM_SUBMIT_ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          _subject: `Portfolio enquiry — ${entry.subject}`,
          _template: "table",
          _captcha: "false",
          Name: entry.name,
          Email: entry.email,
          Phone: entry.phone || "—",
          Subject: entry.subject,
          Message: entry.message,
        }),
      });
      return response.ok ? "sent" : "failed";
    }
  } catch (_) {
    return "failed";
  }
  return "skipped";
}

async function sendWhatsappNotification(entry) {
  if (!CONTACT_NOTIFICATIONS) return "skipped";
  const text = contactNotificationText(entry);
  let attempted = false;
  try {
    if (CALLMEBOT_API_KEY && WHATSAPP_NOTIFY_NUMBER) {
      attempted = true;
      const url =
        `${CALLMEBOT_ENDPOINT}?phone=${encodeURIComponent("+" + WHATSAPP_NOTIFY_NUMBER)}` +
        `&text=${encodeURIComponent(text)}&apikey=${encodeURIComponent(CALLMEBOT_API_KEY)}`;
      const response = await fetchWithTimeout(url, { method: "GET" });
      if (!response.ok) return "failed";
    }
    if (WHATSAPP_WEBHOOK_URL) {
      attempted = true;
      const response = await fetchWithTimeout(WHATSAPP_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to: WHATSAPP_NOTIFY_NUMBER, text, message: entry }),
      });
      if (!response.ok) return "failed";
    }
  } catch (_) {
    return "failed";
  }
  return attempted ? "sent" : "skipped";
}

function whatsappShareUrl(entry) {
  if (!WHATSAPP_NOTIFY_NUMBER) return "";
  const text = `Portfolio enquiry from ${entry.name} (${entry.email}): ${entry.message}`.slice(0, 900);
  return `https://wa.me/${WHATSAPP_NOTIFY_NUMBER}?text=${encodeURIComponent(text)}`;
}

app.get("/", (req, res) => {
  res.json({
    message: "Philemon portfolio backend is running.",
    version: "2.2.0",
    health: "/health",
    notifications: {
      email: emailProviderName(),
      whatsapp: whatsappProviderName(),
    },
    endpoints: [
      "GET /health",
      "GET /api/portfolio",
      "GET /api/profile",
      "PUT /api/profile (admin)",
      "GET /api/stats",
      "PUT /api/stats (admin)",
      "GET /api/skills",
      "PUT /api/skills (admin)",
      "GET /api/qualifications",
      "POST /api/qualifications (admin)",
      "PUT /api/qualifications/:id (admin)",
      "DELETE /api/qualifications/:id (admin)",
      "GET /api/experience",
      "POST /api/experience (admin)",
      "PUT /api/experience/:id (admin)",
      "DELETE /api/experience/:id (admin)",
      "GET /api/certifications",
      "POST /api/certifications (admin)",
      "PUT /api/certifications/:id (admin)",
      "DELETE /api/certifications/:id (admin)",
      "GET /api/languages",
      "POST /api/languages (admin)",
      "PUT /api/languages/:id (admin)",
      "DELETE /api/languages/:id (admin)",
      "GET /api/referees",
      "POST /api/referees (admin)",
      "PUT /api/referees/:id (admin)",
      "DELETE /api/referees/:id (admin)",
      "GET /api/projects",
      "GET /api/projects/:id",
      "POST /api/projects (admin)",
      "PUT /api/projects/:id (admin)",
      "DELETE /api/projects/:id (admin)",
      "POST /api/admin/login",
      "GET /api/admin/session (admin)",
      "POST /api/contact",
      "GET /api/messages (admin)",
      "PATCH /api/messages/:id (admin)",
      "DELETE /api/messages/:id (admin)",
    ],
  });
});

app.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok",
    uptime: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

app.get("/api/portfolio", (req, res) => {
  res.json({
    profile: store.profile,
    stats: store.stats,
    skills: store.skills,
    qualifications: sortedItems(store.qualifications),
    experience: sortedItems(store.experience),
    certifications: sortedItems(store.certifications),
    languages: sortedItems(store.languages),
    referees: sortedItems(store.referees),
    projects: sortedProjects(),
    updatedAt: store.meta.updatedAt,
  });
});

app.get("/api/profile", (req, res) => {
  res.json(store.profile);
});

app.put("/api/profile", requireAuth, (req, res) => {
  const input = req.body;
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return res.status(400).json({ error: "Profile payload must be an object." });
  }

  const next = { ...store.profile };
  for (const [field, max] of Object.entries(PROFILE_FIELDS)) {
    if (input[field] === undefined) continue;
    if (URL_PROFILE_FIELDS.has(field)) {
      const url = normalizeUrl(input[field] || "", max);
      if (url === null) {
        return res.status(400).json({ error: `${field} must be a valid http:// or https:// URL.` });
      }
      next[field] = url;
    } else {
      next[field] = clean(input[field], max);
    }
  }

  if (!next.name || next.name.length < 2) {
    return res.status(400).json({ error: "Name is required." });
  }
  if (!isEmail(next.email || "")) {
    return res.status(400).json({ error: "A valid email address is required." });
  }
  next.initials = (next.initials || next.name.split(/\s+/).map((part) => part[0]).slice(0, 2).join("")).toUpperCase().slice(0, 4);
  next.updatedAt = new Date().toISOString();
  store.profile = next;
  saveStore();
  return res.json({ profile: store.profile });
});

app.get("/api/stats", (req, res) => {
  res.json(store.stats);
});

app.put("/api/stats", requireAuth, (req, res) => {
  const result = validateStats(req.body);
  if (result.error) return res.status(400).json({ error: result.error });
  store.stats = result.value;
  saveStore();
  return res.json({ stats: store.stats });
});

app.get("/api/skills", (req, res) => {
  res.json(store.skills);
});

app.put("/api/skills", requireAuth, (req, res) => {
  const result = validateSkills(req.body);
  if (result.error) return res.status(400).json({ error: result.error });
  store.skills = result.value;
  saveStore();
  return res.json({ skills: store.skills });
});

for (const [collection, config] of Object.entries(COLLECTIONS)) {
  app.get(`/api/${collection}`, (req, res) => {
    res.json(sortedItems(store[collection]));
  });

  app.post(`/api/${collection}`, requireAuth, (req, res) => {
    if (store[collection].length >= config.max) {
      return res.status(400).json({ error: `You can keep at most ${config.max} entries here.` });
    }
    const result = config.validate(req.body);
    if (result.error) return res.status(400).json({ error: result.error });
    const item = {
      id: `${config.prefix}_${crypto.randomBytes(4).toString("hex")}`,
      ...result.value,
    };
    store[collection].push(item);
    saveStore();
    return res.status(201).json({ item, items: sortedItems(store[collection]) });
  });

  app.put(`/api/${collection}/:id`, requireAuth, (req, res) => {
    const index = store[collection].findIndex((entry) => entry.id === req.params.id);
    if (index === -1) return res.status(404).json({ error: "Entry not found." });
    const existing = store[collection][index];
    const result = config.validate(req.body, existing);
    if (result.error) return res.status(400).json({ error: result.error });
    const item = { ...existing, ...result.value, id: existing.id };
    store[collection][index] = item;
    saveStore();
    return res.json({ item, items: sortedItems(store[collection]) });
  });

  app.delete(`/api/${collection}/:id`, requireAuth, (req, res) => {
    const index = store[collection].findIndex((entry) => entry.id === req.params.id);
    if (index === -1) return res.status(404).json({ error: "Entry not found." });
    const [removed] = store[collection].splice(index, 1);
    saveStore();
    return res.json({ deleted: true, id: removed.id, items: sortedItems(store[collection]) });
  });
}

app.get("/api/projects", (req, res) => {
  const projects = sortedProjects();
  res.json({ projects, count: projects.length, updatedAt: store.meta.updatedAt });
});

app.get("/api/projects/:id", (req, res) => {
  const project = store.projects.find((item) => item.id === req.params.id);
  if (!project) return res.status(404).json({ error: "Project not found." });
  return res.json({ project });
});

app.post("/api/admin/login", loginLimiter, (req, res) => {
  if (!adminPassword) {
    return res.status(503).json({
      error: "Admin access is not configured on the server. Set ADMIN_USERNAME and ADMIN_PASSWORD in the backend environment.",
    });
  }
  const username = clean(req.body && req.body.username, 80);
  const password = typeof (req.body && req.body.password) === "string" ? req.body.password : "";
  const validUser = secureCompare(username, adminUsername);
  const validPass = secureCompare(password, adminPassword);
  if (!validUser || !validPass) {
    return res.status(401).json({ error: "Incorrect username or password." });
  }
  const token = signToken(adminUsername);
  return res.json({
    token,
    username: adminUsername,
    expiresIn: Math.floor(TOKEN_TTL_MS / 1000),
    expiresAt: new Date(Date.now() + TOKEN_TTL_MS).toISOString(),
  });
});

app.get("/api/admin/session", requireAuth, (req, res) => {
  res.json({ valid: true, username: req.admin.sub, expiresAt: new Date(req.admin.exp).toISOString() });
});

app.post("/api/projects", requireAuth, (req, res) => {
  const result = validateProject(req.body);
  if (result.error) return res.status(400).json({ error: result.error });

  const now = new Date().toISOString();
  const project = {
    id: `prj_${crypto.randomBytes(5).toString("hex")}`,
    ...result.value,
    createdAt: now,
    updatedAt: now,
  };
  store.projects.push(project);
  saveStore();
  return res.status(201).json({ project, projects: sortedProjects() });
});

app.put("/api/projects/:id", requireAuth, (req, res) => {
  const index = store.projects.findIndex((item) => item.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: "Project not found." });

  const existing = store.projects[index];
  const result = validateProject(req.body, existing);
  if (result.error) return res.status(400).json({ error: result.error });

  const project = {
    ...existing,
    ...result.value,
    id: existing.id,
    createdAt: existing.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  store.projects[index] = project;
  saveStore();
  return res.json({ project, projects: sortedProjects() });
});

app.delete("/api/projects/:id", requireAuth, (req, res) => {
  const index = store.projects.findIndex((item) => item.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: "Project not found." });
  const [removed] = store.projects.splice(index, 1);
  saveStore();
  return res.json({ deleted: true, id: removed.id, projects: sortedProjects() });
});

app.post("/api/contact", contactLimiter, asyncHandler(async (req, res) => {
  const body = req.body || {};
  if (clean(body.website, 100)) {
    return res.status(201).json({ ok: true, message: "Thanks — your message has been received." });
  }

  const name = clean(body.name, 120);
  const email = clean(body.email, 160);
  const phone = clean(body.phone, 40);
  const subject = clean(body.subject, 160) || "Portfolio enquiry";
  const message = clean(body.message, 3000);

  if (name.length < 2) return res.status(400).json({ error: "Please enter your name." });
  if (!isEmail(email)) return res.status(400).json({ error: "Please enter a valid email address." });
  if (message.length < 10) return res.status(400).json({ error: "Please write a message of at least 10 characters." });

  const entry = {
    id: `msg_${crypto.randomBytes(5).toString("hex")}`,
    name,
    email,
    phone,
    subject,
    message,
    read: false,
    createdAt: new Date().toISOString(),
  };
  store.messages.push(entry);
  if (store.messages.length > 500) store.messages = store.messages.slice(-500);
  saveStore();

  const [emailStatus, whatsappStatus] = await Promise.all([
    sendEmailNotification(entry),
    sendWhatsappNotification(entry),
  ]);
  if (emailStatus === "failed") console.warn(`Email notification failed for message ${entry.id}`);
  if (whatsappStatus === "failed") console.warn(`WhatsApp notification failed for message ${entry.id}`);

  return res.status(201).json({
    ok: true,
    message: "Thanks — your message has been received.",
    id: entry.id,
    notifications: { email: emailStatus, whatsapp: whatsappStatus },
    whatsappUrl: whatsappShareUrl(entry),
  });
}));

app.get("/api/messages", requireAuth, (req, res) => {
  const messages = [...store.messages].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json({
    messages,
    count: messages.length,
    unread: messages.filter((item) => !item.read).length,
  });
});

app.patch("/api/messages/:id", requireAuth, (req, res) => {
  const message = store.messages.find((item) => item.id === req.params.id);
  if (!message) return res.status(404).json({ error: "Message not found." });
  message.read = req.body && req.body.read !== undefined ? Boolean(req.body.read) : true;
  saveStore();
  return res.json({ message });
});

app.delete("/api/messages/:id", requireAuth, (req, res) => {
  const index = store.messages.findIndex((item) => item.id === req.params.id);
  if (index === -1) return res.status(404).json({ error: "Message not found." });
  store.messages.splice(index, 1);
  saveStore();
  return res.json({ deleted: true });
});

app.use("/api", (req, res) => {
  res.status(404).json({ error: "API route not found." });
});

app.use((error, req, res, next) => {
  if (error && error.type === "entity.too.large") {
    return res.status(413).json({ error: "Request body is too large." });
  }
  if (error && error.message === "Origin not allowed by CORS") {
    return res.status(403).json({ error: "This origin is not allowed to access the API." });
  }
  console.error(error);
  return res.status(500).json({ error: "Something went wrong on the server." });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Portfolio API listening on port ${PORT}`);
    console.log(`Data file: ${DATA_FILE}`);
    if (!adminPassword) {
      console.log("Admin login is disabled until ADMIN_PASSWORD is set in the environment.");
    }
  });
}

module.exports = app;
