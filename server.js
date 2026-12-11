'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;

/* ------------------------- إعدادات الإدارة ------------------------- */
const ADMIN_USER = String(process.env.ADMIN_USER || 'admin').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASS || 'CR7';
const SESSION_SECRET = process.env.SESSION_SECRET ||
    crypto.createHash('sha256').update('cr7-session:' + ADMIN_PASSWORD).digest('hex');
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 ساعة

/* ------------------------- إعدادات العرض ------------------------- */
const TOTAL_BYTES = Math.round((parseFloat(process.env.TOTAL_GB || '100') || 100) * 1024 * 1024 * 1024);
const UPDATE_INTERVAL_HOURS = String(process.env.UPDATE_INTERVAL_HOURS || '6');
const MAX_HOURS = 24 * 365;

/* ------------------------- مكان تخزين البيانات ------------------------- */
function resolveDataDir() {
    if (process.env.DATA_DIR) return process.env.DATA_DIR;
    if (fs.existsSync('/data')) return '/data';
    return __dirname;
}
const DATA_DIR = resolveDataDir();
const DB_FILE = path.join(DATA_DIR, 'db.json');

app.set('trust proxy', 1);
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' }
}));
app.use(express.json({ limit: '512kb' }));
app.use(express.urlencoded({ extended: true, limit: '512kb' }));
app.use(cookieParser());

/* ------------------------- CORS ------------------------- */
app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
        res.header('Access-Control-Allow-Origin', origin);
        res.header('Vary', 'Origin');
        res.header('Access-Control-Allow-Credentials', 'true');
    }
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, x-admin-pass, Authorization');
    res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

/* ------------------------- Rate Limit ------------------------- */
const apiLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { ok: false, success: false, error: 'محاولات كثيرة، انتظر قليلاً ثم أعد المحاولة.' }
});

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { ok: false, success: false, error: 'محاولات دخول كثيرة، انتظر 15 دقيقة.' }
});

/* ------------------------- أدوات مساعدة ------------------------- */
function safeEqual(a, b) {
    const A = Buffer.from(String(a == null ? '' : a));
    const B = Buffer.from(String(b == null ? '' : b));
    if (A.length !== B.length) {
        crypto.timingSafeEqual(A, A);
        return false;
    }
    return crypto.timingSafeEqual(A, B);
}

const b64url = (buf) => Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function signSession(payload) {
    const body = b64url(JSON.stringify(payload));
    const sig = b64url(crypto.createHmac('sha256', SESSION_SECRET).update(body).digest());
    return body + '.' + sig;
}

function verifySession(token) {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 2) return false;
        const expected = b64url(crypto.createHmac('sha256', SESSION_SECRET).update(parts[0]).digest());
        if (!safeEqual(parts[1], expected)) return false;
        const data = JSON.parse(Buffer.from(parts[0], 'base64').toString('utf8'));
        if (!data || !data.exp || Date.now() >= data.exp) return false;
        return data;
    } catch (e) {
        return false;
    }
}

function isHttps(req) {
    return req.secure || String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}

function baseUrlOf(req) {
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() || req.protocol || 'https';
    return `${proto}://${req.get('host')}`;
}

/* ------------------------- المميزات ------------------------- */
const DEFAULT_FEATURES = [
    'aim_gloo',
    'hs_medkit_revive',
    'aim_climb',
    'neck_medkit_revive'
];

const FEATURE_LABELS = {
    aim_gloo: { remarks: "CR7_AIM_GLOO_HAPP", label: "أيم بوت + ثلجة مقلوبة" },
    hs_medkit_revive: { remarks: "CR7_HS_MEDKIT_REVIVE_HAPP", label: "هيد شوت حلال + ميدكت سريع + ريفايف" },
    aim_climb: { remarks: "CR7_AIM_CLIMB_HAPP", label: "أيم بوت + تسلّق الدروب الحلال" },
    neck_medkit_revive: { remarks: "CR7_NECK_MEDKIT_REVIVE_HAPP", label: "أيم نك + ميدكت سريع + ريفايف" }
};

function cloneJson(obj) {
    return JSON.parse(JSON.stringify(obj));
}

function parseValidJsonObject(raw) {
    if (!raw) return null;
    try {
        const parsed = (typeof raw === 'string') ? JSON.parse(raw) : raw;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
        return parsed;
    } catch {
        return null;
    }
}

/* بناء كود JSON الخاص بالميزة اعتماداً فقط على كود JSON الذي وضعه الأدمن */
function resolveFeatureJson(data, featureKey) {
    const feat = String(featureKey || 'aim_gloo').trim();
    const prof = FEATURE_LABELS[feat] || {
        remarks: `CR7_${feat.toUpperCase()}_HAPP`,
        label: feat.toUpperCase()
    };

    let sourceObj = null;
    if (data.customFeatureJson && data.customFeatureJson[feat]) {
        sourceObj = parseValidJsonObject(data.customFeatureJson[feat]);
    }
    if (!sourceObj && data.masterJson) {
        sourceObj = parseValidJsonObject(data.masterJson);
    }
    if (!sourceObj && data.featureJson && data.featureJson[feat]) {
        sourceObj = parseValidJsonObject(data.featureJson[feat]);
    }
    if (!sourceObj) return null;

    const cfg = cloneJson(sourceObj);
    if (!cfg.remarks) cfg.remarks = prof.remarks;
    cfg.cr7Feature = feat;
    cfg.cr7FeatureName = prof.label;
    return cfg;
}

/* ------------------------- توجيه Happ (happ://crypto و happ://add) ------------------------- */
function formatHappLaunchLink(subUrl, serverConfig) {
    const sc = serverConfig || {};
    const useCrypto = !!sc.cryptoRedirect;
    const useDirect = sc.directLink !== false;
    const customCryptoPrefix = String(sc.cryptoPrefix || '').trim();

    if (useCrypto) {
        if (customCryptoPrefix) {
            if (/^happ:\/\/crypto/i.test(customCryptoPrefix)) {
                const sep = customCryptoPrefix.includes('?') ? '&' : (customCryptoPrefix.endsWith('/') ? '' : '/');
                return `${customCryptoPrefix}${sep}${encodeURIComponent(subUrl)}`;
            }
            const cleanPrefix = customCryptoPrefix.replace(/^happ:\/\//i, '').replace(/^\/+|\/+$/g, '');
            return `happ://crypto/${cleanPrefix}/${encodeURIComponent(subUrl)}`;
        }
        return `happ://crypto/${encodeURIComponent(subUrl)}`;
    }

    if (useDirect) {
        return `happ://add/${subUrl}`;
    }
    return subUrl;
}

function rebuildAllFeatureLinks(data, baseUrl) {
    if (!data.links || typeof data.links !== 'object') data.links = {};
    if (!data.featureJson || typeof data.featureJson !== 'object') data.featureJson = {};

    for (const feat of DEFAULT_FEATURES) {
        const resolved = resolveFeatureJson(data, feat);
        if (resolved) {
            data.featureJson[feat] = resolved;
        } else {
            delete data.featureJson[feat];
        }
        const rawSub = `${baseUrl}/api/sub/${encodeURIComponent(feat)}`;
        data.links[feat] = formatHappLaunchLink(rawSub, data.serverConfig);
    }
    data.link = data.links.aim_gloo || Object.values(data.links)[0] || '';
}

/* ------------------------- قاعدة البيانات ------------------------- */
const DEFAULT_SERVER_CONFIG = () => ({
    cryptoRedirect: true,
    cryptoPrefix: "",
    updateOnOpen: true,
    directLink: true
});

function normalizeDB(data) {
    if (!data || typeof data !== 'object' || Array.isArray(data)) data = {};

    if (!data.keys || typeof data.keys !== 'object' || Array.isArray(data.keys)) {
        data.keys = {
            "CR7ADMINDEMOKEY": {
                code: "CR7-ADMIN-DEMO-KEY",
                durationMs: 7 * 24 * 3600 * 1000,
                expiresAt: null,
                hwid: null
            }
        };
    }

    if (!data.maint || typeof data.maint !== 'object') {
        data.maint = { on: false, msg: "نقوم بأعمال الصيانة. كل شيء متوقف مؤقتاً حتى نعود." };
    }
    data.maint.on = !!data.maint.on;
    if (typeof data.maint.msg !== 'string' || !data.maint.msg.trim()) {
        data.maint.msg = "نقوم بأعمال الصيانة. كل شيء متوقف مؤقتاً حتى نعود.";
    }

    if (!data.links || typeof data.links !== 'object' || Array.isArray(data.links)) data.links = {};
    if (!data.featureJson || typeof data.featureJson !== 'object' || Array.isArray(data.featureJson)) data.featureJson = {};
    if (!data.customFeatureJson || typeof data.customFeatureJson !== 'object' || Array.isArray(data.customFeatureJson)) data.customFeatureJson = {};

    if (data.masterJson !== null && data.masterJson !== undefined) {
        const validMaster = parseValidJsonObject(data.masterJson);
        data.masterJson = validMaster || null;
    } else {
        data.masterJson = null;
    }

    if (!data.serverConfig || typeof data.serverConfig !== 'object') data.serverConfig = DEFAULT_SERVER_CONFIG();
    const sc = data.serverConfig;
    if (typeof sc.cryptoRedirect !== 'boolean') sc.cryptoRedirect = true;
    if (typeof sc.cryptoPrefix !== 'string') sc.cryptoPrefix = '';
    if (typeof sc.updateOnOpen !== 'boolean') sc.updateOnOpen = true;
    if (typeof sc.directLink !== 'boolean') sc.directLink = true;

    for (const feat of DEFAULT_FEATURES) {
        const resolved = resolveFeatureJson(data, feat);
        if (resolved) data.featureJson[feat] = resolved;
    }

    if (typeof data.link !== 'string') data.link = '';
    if (!data.link) {
        data.link = data.links.aim_gloo || Object.values(data.links).find(v => typeof v === 'string' && v.trim()) || "";
    }

    return data;
}

function loadDB() {
    let data = null;
    try {
        if (fs.existsSync(DB_FILE)) data = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    } catch (e) {
        console.error('DB Load Error:', e.message);
        try {
            if (fs.existsSync(DB_FILE)) fs.copyFileSync(DB_FILE, DB_FILE + '.broken-' + Date.now());
        } catch (_) {}
    }
    return normalizeDB(data);
}

function saveDB(data) {
    try {
        if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
        const tmp = DB_FILE + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
        fs.renameSync(tmp, DB_FILE);
    } catch (e) {
        console.error('DB Save Error:', e.message);
    }
}

let db = loadDB();
if (!fs.existsSync(DB_FILE)) saveDB(db);

/* ------------------------- حماية الأدمن ------------------------- */
function requireAdmin(req, res, next) {
    const cookieToken = req.cookies && req.cookies.cr7_admin;
    if (cookieToken && verifySession(cookieToken)) return next();

    const auth = String(req.headers.authorization || '');
    if (auth.toLowerCase().startsWith('bearer ')) {
        if (verifySession(auth.slice(7).trim())) return next();
    }

    const legacy = req.headers['x-admin-pass'] || (req.body && req.body.adminPass);
    if (legacy && safeEqual(legacy, ADMIN_PASSWORD)) return next();

    return res.status(401).json({ success: false, error: "كلمة مرور الإدارة غير صحيحة!" });
}

/* ------------------------- الملفات الثابتة ------------------------- */
app.get('/_next/*', (req, res) => {
    res.type('application/javascript').send('// chunk bypassed');
});

app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'ignore' }));
app.use(express.static(__dirname, { dotfiles: 'deny' }));

app.get(['/assets/image_0_67715.webp', '/logo.webp', '/logo.png', '/logo.jpg', '/logo.jpeg', '/logo.svg'], (req, res, next) => {
    const publicDir = path.join(__dirname, 'public');
    const candidates = [
        path.basename(req.path),
        'logo.webp', 'logo.png', 'logo.jpg', 'logo.jpeg', 'logo.svg', 'image_0_67715.webp'
    ];
    for (const file of candidates) {
        const fullPath = path.join(publicDir, file);
        if (fs.existsSync(fullPath)) return res.sendFile(fullPath);
        const subAssetPath = path.join(publicDir, 'assets', file);
        if (fs.existsSync(subAssetPath)) return res.sendFile(subAssetPath);
    }
    try {
        if (fs.existsSync(publicDir)) {
            const img = fs.readdirSync(publicDir).find(f => /\.(webp|png|jpe?g|svg)$/i.test(f));
            if (img) return res.sendFile(path.join(publicDir, img));
        }
    } catch (e) {}
    next();
});

app.get('/health', (req, res) => res.json({ ok: true, uptime: process.uptime() }));

app.get('/', (req, res) => {
    const publicIndex = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(publicIndex)) return res.sendFile(publicIndex);
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/admin', (req, res) => {
    const publicAdmin = path.join(__dirname, 'public', 'admin.html');
    if (fs.existsSync(publicAdmin)) return res.sendFile(publicAdmin);
    res.sendFile(path.join(__dirname, 'admin.html'));
});

/* ------------------------- 1. حالة الصيانة ------------------------- */
app.get('/api/maint', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ on: !!db.maint.on, msg: db.maint.msg });
});

/* ------------------------- 2. ملف JSON الاشتراك ------------------------- */
app.get('/api/sub/:feature', apiLimiter, (req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');

    const feature = String(req.params.feature || 'aim_gloo').trim();
    const keyCode = String(req.query.key || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();

    let expireTs = 0;
    if (keyCode) {
        const rec = db.keys[keyCode];
        if (!rec || (rec.expiresAt && Date.now() >= rec.expiresAt)) {
            return res.status(403).json({ error: "اشتراك غير صالح أو منتهي" });
        }
        if (rec.expiresAt) expireTs = Math.floor(rec.expiresAt / 1000);
    }

    const jsonPayload = resolveFeatureJson(db, feature);
    if (!jsonPayload) {
        return res.status(404).json({ error: "لم يتم وضع كود JSON في لوحة الأدمن بعد." });
    }

    const updateOnOpen = !db.serverConfig || db.serverConfig.updateOnOpen !== false;

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Profile-Title', `CR7-${feature.toUpperCase()}`);
    res.setHeader('Profile-Update-Interval', UPDATE_INTERVAL_HOURS);
    res.setHeader('Subscription-Auto-Update', updateOnOpen ? '1' : '0');
    res.setHeader('Update-On-Open', updateOnOpen ? 'true' : 'false');
    res.setHeader('Subscription-Userinfo', `upload=0; download=0; total=${TOTAL_BYTES}; expire=${expireTs}`);
    res.send(JSON.stringify(jsonPayload, null, 2));
});

/* ------------------------- 3. التحقق من الكود وربطه بكود JSON ------------------------- */
function handleRedeem(req, res) {
    res.setHeader('Cache-Control', 'no-store');

    if (db.maint.on) {
        return res.json({ ok: false, success: false, error: db.maint.msg || "الموقع تحت الصيانة حالياً." });
    }

    const inputCode = (req.body && (req.body.code || req.body.key || req.body.license)) || '';
    const rawCode = String(inputCode).replace(/[^A-Za-z0-9]/g, '').toUpperCase();

    const ua = String(req.headers['user-agent'] || '').slice(0, 120);
    const hwid = String((req.body && (req.body.hwid || req.body.deviceId)) || '').trim() ||
        'WEB-' + crypto.createHash('sha256').update(ua || 'unknown').digest('hex').slice(0, 16).toUpperCase();

    const requestedFeature = String((req.body && (req.body.link || req.body.feature)) || '').trim();

    if (!rawCode || rawCode.length < 12) {
        return res.json({ ok: false, success: false, error: "أدخل مفتاح الدخول كاملاً." });
    }

    const record = db.keys[rawCode];
    if (!record) {
        return res.json({ ok: false, success: false, error: "مفتاح الدخول غير صحيح أو غير موجود." });
    }

    const hasAnyJson = !!(db.masterJson || Object.keys(db.customFeatureJson || {}).length || Object.keys(db.featureJson || {}).length);
    if (!hasAnyJson) {
        return res.json({ ok: false, success: false, error: "لم يتم إعداد كود JSON في لوحة الأدمن بعد." });
    }

    const now = Date.now();
    const durationMs = Number(record.durationMs) > 0 ? Number(record.durationMs) : 24 * 3600 * 1000;

    if (!record.expiresAt) {
        record.durationMs = durationMs;
        record.expiresAt = now + durationMs;
        record.hwid = hwid;
        saveDB(db);
    } else {
        if (record.hwid && record.hwid !== hwid) {
            return res.json({ ok: false, success: false, error: "هذا المفتاح مرتبط بجهاز آخر ولا يمكن نقله." });
        }
        if (now >= record.expiresAt) {
            return res.json({ ok: false, success: false, error: "انتهت صلاحية المفتاح. لا يمكن استخدامه مرة أخرى." });
        }
    }

    const left = Math.max(0, record.expiresAt - now);
    const baseUrl = baseUrlOf(req);

    const dynamicLinks = {};
    for (const feat of DEFAULT_FEATURES) {
        const subUrl = `${baseUrl}/api/sub/${encodeURIComponent(feat)}?key=${rawCode}`;
        dynamicLinks[feat] = formatHappLaunchLink(subUrl, db.serverConfig);
    }

    let selectedLink = "";
    if (requestedFeature && dynamicLinks[requestedFeature]) {
        selectedLink = dynamicLinks[requestedFeature];
    } else if (record.assignedFeature && dynamicLinks[record.assignedFeature]) {
        selectedLink = dynamicLinks[record.assignedFeature];
    } else {
        selectedLink = dynamicLinks.aim_gloo || Object.values(dynamicLinks)[0] || "";
    }

    return res.json({
        ok: true,
        success: true,
        left,
        total: durationMs,
        link: selectedLink,
        links: dynamicLinks,
        cryptoRedirect: !!(db.serverConfig && db.serverConfig.cryptoRedirect),
        directLink: !db.serverConfig || db.serverConfig.directLink !== false,
        updateOnOpen: !db.serverConfig || db.serverConfig.updateOnOpen !== false
    });
}

app.post(['/api/redeem', '/api/login', '/api/verify'], apiLimiter, handleRedeem);

/* ------------------------- 4. تسجيل دخول الأدمن ------------------------- */
app.post('/api/admin/login', loginLimiter, (req, res) => {
    const user = String((req.body && (req.body.username || req.body.user || req.body.name)) || '').trim();
    const pass = String((req.body && (req.body.password || req.body.pass || req.body.adminPass)) || '');

    if (!safeEqual(user, ADMIN_USER) || !safeEqual(pass, ADMIN_PASSWORD)) {
        return res.status(401).json({ success: false, error: "اسم المستخدم أو كلمة المرور غير صحيحة!" });
    }

    const expiresAt = Date.now() + SESSION_TTL_MS;
    const token = signSession({ u: ADMIN_USER, exp: expiresAt });

    res.cookie('cr7_admin', token, {
        httpOnly: true,
        sameSite: 'strict',
        secure: isHttps(req),
        maxAge: SESSION_TTL_MS,
        path: '/'
    });

    res.json({ success: true, ok: true, token, expiresAt });
});

app.post('/api/admin/logout', (req, res) => {
    res.clearCookie('cr7_admin', { path: '/' });
    res.json({ success: true });
});

app.get('/api/admin/session', requireAdmin, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, user: ADMIN_USER });
});

/* ------------------------- 5. مسارات لوحة الإدارة ------------------------- */
app.get('/api/admin/settings', requireAdmin, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const baseUrl = baseUrlOf(req);
    rebuildAllFeatureLinks(db, baseUrl);
    res.json({
        success: true,
        maint: db.maint,
        link: db.link,
        links: db.links,
        serverConfig: db.serverConfig,
        masterJson: db.masterJson,
        featureJson: db.featureJson,
        customFeatureJson: db.customFeatureJson,
        keys: Object.values(db.keys),
        storagePath: DB_FILE
    });
});

app.post('/api/admin/generate', requireAdmin, (req, res) => {
    let hours = parseFloat(req.body && req.body.hours);
    if (!Number.isFinite(hours) || hours <= 0) hours = 1;
    if (hours > MAX_HOURS) hours = MAX_HOURS;

    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const part = () => Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join('');

    let formattedKey = `CR7-${part()}-${part()}-${part()}`;
    let rawCode = formattedKey.replace(/-/g, '').toUpperCase();
    let guard = 0;
    while (db.keys[rawCode] && guard < 50) {
        formattedKey = `CR7-${part()}-${part()}-${part()}`;
        rawCode = formattedKey.replace(/-/g, '').toUpperCase();
        guard++;
    }

    const baseUrl = baseUrlOf(req);
    const boundLinks = {};
    for (const feat of DEFAULT_FEATURES) {
        const subUrl = `${baseUrl}/api/sub/${encodeURIComponent(feat)}?key=${rawCode}`;
        boundLinks[feat] = formatHappLaunchLink(subUrl, db.serverConfig);
    }

    const durationMs = Math.round(hours * 3600 * 1000);
    db.keys[rawCode] = {
        code: formattedKey,
        durationMs,
        expiresAt: null,
        hwid: null,
        boundToJson: true,
        launchLink: boundLinks.aim_gloo || ''
    };
    saveDB(db);

    res.json({
        success: true,
        ok: true,
        key: formattedKey,
        hours,
        durationMs,
        links: boundLinks,
        hasJson: !!(db.masterJson || Object.keys(db.customFeatureJson || {}).length)
    });
});

app.post('/api/admin/maintenance', requireAdmin, (req, res) => {
    db.maint.on = !!(req.body && req.body.on);
    if (req.body && typeof req.body.msg === 'string' && req.body.msg.trim()) {
        db.maint.msg = req.body.msg.trim();
    }
    saveDB(db);
    res.json({ success: true, maint: db.maint });
});

/* حفظ كود JSON الرئيسي أو تخصيص ميزة + إعدادات happ://crypto و Update on Open */
app.post('/api/admin/links', requireAdmin, (req, res) => {
    const baseUrl = baseUrlOf(req);

    if (req.body && req.body.serverConfig && typeof req.body.serverConfig === 'object') {
        const src = req.body.serverConfig;
        db.serverConfig = {
            cryptoRedirect: src.cryptoRedirect !== false,
            cryptoPrefix: String(src.cryptoPrefix || '').trim(),
            updateOnOpen: src.updateOnOpen !== false,
            directLink: src.directLink !== false
        };
    }

    if (req.body && req.body.json !== undefined) {
        const target = String(req.body.target || 'all').trim();
        const rawJson = String(req.body.json || '').trim();

        if (!rawJson) {
            return res.json({ success: false, error: "يرجى لصق كود JSON أولاً." });
        }

        let parsedObj = null;
        try {
            parsedObj = JSON.parse(rawJson);
        } catch (err) {
            return res.json({ success: false, error: "خطأ في صيغة JSON: " + err.message });
        }

        if (!parsedObj || typeof parsedObj !== 'object' || Array.isArray(parsedObj)) {
            return res.json({ success: false, error: "يجب أن يبدأ كود JSON بـ { وينتهي بـ }." });
        }

        if (target === 'all') {
            db.masterJson = parsedObj;
            if (req.body.overrideAllFeatures) {
                db.customFeatureJson = {};
            }
        } else {
            db.customFeatureJson[target] = parsedObj;
            if (!db.masterJson) db.masterJson = parsedObj;
        }
    }

    rebuildAllFeatureLinks(db, baseUrl);
    saveDB(db);

    res.json({
        success: true,
        link: db.link,
        links: db.links,
        serverConfig: db.serverConfig,
        masterJson: db.masterJson,
        featureJson: db.featureJson,
        customFeatureJson: db.customFeatureJson
    });
});

app.post('/api/admin/feature-json', requireAdmin, (req, res) => {
    const feature = String((req.body && req.body.feature) || 'all').trim();
    const rawJson = req.body && req.body.json;
    const clearJson = !!(req.body && req.body.clearJson);
    const baseUrl = baseUrlOf(req);

    if (clearJson) {
        if (feature === 'all') {
            db.masterJson = null;
            db.customFeatureJson = {};
            db.featureJson = {};
        } else {
            delete db.customFeatureJson[feature];
        }
    } else {
        const parsedObj = parseValidJsonObject(rawJson);
        if (!parsedObj) {
            return res.json({ success: false, error: "صيغة JSON غير صحيحة أو فارغة." });
        }
        if (feature === 'all') {
            db.masterJson = parsedObj;
        } else {
            db.customFeatureJson[feature] = parsedObj;
            if (!db.masterJson) db.masterJson = parsedObj;
        }
    }

    rebuildAllFeatureLinks(db, baseUrl);
    saveDB(db);

    res.json({
        success: true,
        feature,
        masterJson: db.masterJson,
        featureJson: db.featureJson,
        customFeatureJson: db.customFeatureJson,
        links: db.links
    });
});

app.post('/api/admin/key-action', requireAdmin, (req, res) => {
    const rawCode = String((req.body && req.body.code) || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    const action = String((req.body && req.body.action) || '').toLowerCase();

    if (!db.keys[rawCode]) {
        return res.json({ success: false, error: "الكود غير موجود" });
    }

    if (action === 'delete') {
        delete db.keys[rawCode];
    } else if (action === 'reset') {
        db.keys[rawCode].hwid = null;
    } else {
        return res.json({ success: false, error: "عملية غير معروفة" });
    }

    saveDB(db);
    res.json({ success: true });
});

app.get('/api/admin/backup', requireAdmin, (req, res) => {
    res.setHeader('Content-Disposition', `attachment; filename="cr7-backup-${Date.now()}.json"`);
    res.json({ success: true, backup: db });
});

app.post('/api/admin/restore', requireAdmin, (req, res) => {
    const incoming = req.body && req.body.backup;
    if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming) ||
        !incoming.keys || typeof incoming.keys !== 'object' || Array.isArray(incoming.keys)) {
        return res.json({ success: false, error: "ملف النسخة الاحتياطية غير صالح!" });
    }

    const restored = normalizeDB(incoming);
    rebuildAllFeatureLinks(restored, baseUrlOf(req));
    db = restored;
    saveDB(db);
    res.json({ success: true });
});

/* ------------------------- التشغيل ------------------------- */
const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`CR7 Server running on http://0.0.0.0:${PORT} | DB: ${DB_FILE}`);
    if (ADMIN_PASSWORD === 'CR7') {
        console.warn('[!] تحذير: كلمة سر الأدمن الافتراضية CR7 مفعّلة. اضبط ADMIN_PASS في Railway فوراً.');
    }
    if (!process.env.SESSION_SECRET) {
        console.warn('[!] تحذير: SESSION_SECRET غير مضبوط، يتم استخدام مفتاح مشتق من كلمة السر.');
    }
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('uncaughtException', (e) => console.error('uncaughtException:', e));

module.exports = app;
