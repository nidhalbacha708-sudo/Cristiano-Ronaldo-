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
app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: true, limit: '256kb' }));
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

/* تحويل أي رابط اشتراك إلى رابط مباشر لتطبيق Happ */
function ensureDirectHappUrl(rawUrl) {
    const clean = String(rawUrl || '').trim();
    if (!clean) return '';
    if (clean.startsWith('happ://')) return clean;
    if (clean.startsWith('http://') || clean.startsWith('https://')) return `happ://add/${clean}`;
    return clean;
}

/* بناء كود JSON نظيف لـ Xray-core / Happ مع دعم Hysteria2 الكامل ومميزات CR7 */
function buildHappJsonConfig(serverInfo, featureKey) {
    const host = (serverInfo.host || 'proxy-eu.dripwire.cc').trim();
    const port = parseInt(serverInfo.port, 10) || 443;
    const username = (serverInfo.username || '').trim();
    const password = (serverInfo.password || serverInfo.uuid || '').trim();
    const authValue = (serverInfo.auth || (username && password ? `${username}:${password}` : password) || '4242787533:9d2ace2a47e24284').trim();
    const sni = (serverInfo.sni || host).trim();
    const wsPath = (serverInfo.path || '/').trim() || '/';
    const rawProto = (serverInfo.protocol || 'hysteria2').toLowerCase();
    const protocol = (rawProto === 'hysteria2') ? 'hysteria' : rawProto;
    const network = (protocol === 'hysteria') ? 'hysteria' : (serverInfo.network || 'ws').toLowerCase();
    const security = (serverInfo.security || 'tls').toLowerCase();
    const fingerprint = (serverInfo.fp || 'chrome').trim() || 'chrome';
    const alpnList = (protocol === 'hysteria') ? ["h3"] : ["h2", "http/1.1"];

    const featureProfiles = {
        aim_gloo: {
            label: "CR7 - AIM BOT + GLOO",
            dns: ["1.1.1.1", "1.0.0.1"],
            strategy: "IPIfNonMatch",
            blockDomains: ["domain:crashlytics.com", "domain:app-measurement.com", "domain:firebaselogging.googleapis.com"]
        },
        hs_medkit_revive: {
            label: "CR7 - HEADSHOT + MEDKIT",
            dns: ["8.8.8.8", "8.8.4.4"],
            strategy: "IPIfNonMatch",
            blockDomains: ["domain:crashlytics.com", "domain:sentry.io"]
        },
        aim_climb: {
            label: "CR7 - AIM + DROP CLIMB",
            dns: ["1.0.0.1", "1.1.1.1"],
            strategy: "IPIfNonMatch",
            blockDomains: ["domain:crashlytics.com", "domain:app-measurement.com"]
        },
        neck_medkit_revive: {
            label: "CR7 - NECK AIM + REVIVE",
            dns: ["9.9.9.9", "149.112.112.112"],
            strategy: "IPIfNonMatch",
            blockDomains: ["domain:crashlytics.com", "domain:firebaselogging.googleapis.com"]
        }
    };

    const meta = featureProfiles[featureKey] || {
        label: `CR7 - ${String(featureKey || 'VIP').toUpperCase()}`,
        dns: ["1.1.1.1", "8.8.8.8"],
        strategy: "IPIfNonMatch",
        blockDomains: ["domain:crashlytics.com", "domain:app-measurement.com"]
    };

    let outboundSettings = {};
    if (protocol === 'hysteria') {
        outboundSettings = {
            address: host,
            level: 8,
            port: port,
            security: "auto",
            version: 2
        };
    } else if (protocol === 'trojan') {
        outboundSettings = { servers: [{ address: host, port, password }] };
    } else if (protocol === 'socks') {
        outboundSettings = {
            servers: [{
                address: host,
                port,
                ...(username && password ? { users: [{ user: username, pass: password }] } : {})
            }]
        };
    } else if (protocol === 'vmess') {
        outboundSettings = {
            vnext: [{ address: host, port, users: [{ id: password, alterId: 0, security: "auto" }] }]
        };
    } else {
        outboundSettings = {
            vnext: [{ address: host, port, users: [{ id: password, encryption: "none" }] }]
        };
    }

    const effectiveSecurity = (protocol === 'socks') ? 'none' : security;
    const streamSettings = {
        finalmask: {},
        network,
        security: effectiveSecurity
    };

    if (protocol === 'hysteria') {
        streamSettings.hysteriaSettings = {
            auth: authValue,
            version: 2
        };
    }

    if (effectiveSecurity === 'tls') {
        streamSettings.tlsSettings = {
            alpn: alpnList,
            serverName: sni,
            show: false,
            ...(protocol !== 'hysteria' ? { allowInsecure: true, fingerprint } : {})
        };
    } else if (effectiveSecurity === 'reality') {
        streamSettings.realitySettings = {
            serverName: sni,
            fingerprint,
            publicKey: serverInfo.publicKey || "",
            shortId: serverInfo.shortId || "",
            spiderX: "/"
        };
    }

    if (network === 'ws') {
        streamSettings.wsSettings = { path: wsPath, headers: { Host: sni } };
    } else if (network === 'grpc') {
        streamSettings.grpcSettings = { serviceName: wsPath.replace(/^\//, '') || 'grpc', multiMode: true };
    } else if (network === 'tcp') {
        streamSettings.tcpSettings = { header: { type: "none" } };
    }

    return {
        api: {
            listen: "[::1]:10085",
            services: ["StatsService"],
            tag: "api"
        },
        dns: {
            hosts: {
                "domain:googleapis.cn": "googleapis.com"
            },
            queryStrategy: "UseIP",
            servers: [
                meta.dns[0] || "1.1.1.1",
                { address: meta.dns[0] || "1.1.1.1", domains: [], port: 53 },
                { address: meta.dns[1] || "8.8.8.8", domains: [], port: 53 }
            ]
        },
        inbounds: [
            {
                listen: "127.0.0.1",
                port: 10808,
                protocol: "socks",
                settings: {
                    auth: "noauth",
                    udp: true,
                    userLevel: 8
                },
                sniffing: {
                    destOverride: ["http", "tls", "quic"],
                    enabled: true
                },
                tag: "socks"
            }
        ],
        log: {
            loglevel: "warning"
        },
        outbounds: [
            {
                mux: {
                    concurrency: -1,
                    enabled: false,
                    xudpConcurrency: 8,
                    xudpProxyUDP443: ""
                },
                protocol,
                settings: outboundSettings,
                streamSettings,
                tag: "proxy"
            },
            {
                protocol: "freedom",
                tag: "direct"
            },
            {
                protocol: "blackhole",
                tag: "block"
            }
        ],
        policy: {
            levels: {
                "8": {
                    connIdle: 300,
                    downlinkOnly: 1,
                    handshake: 4,
                    uplinkOnly: 1
                }
            },
            system: {
                statsOutboundUplink: true,
                statsOutboundDownlink: true
            }
        },
        remarks: meta.label,
        routing: {
            domainStrategy: meta.strategy,
            rules: [
                {
                    type: "field",
                    domain: meta.blockDomains,
                    outboundTag: "block"
                },
                {
                    ip: ["1.1.1.1"],
                    outboundTag: "proxy",
                    port: "53"
                },
                {
                    ip: ["8.8.8.8"],
                    outboundTag: "direct",
                    port: "53"
                },
                {
                    ip: [
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                        "224.0.0.0/4",
                        "255.255.255.255"
                    ],
                    outboundTag: "direct"
                }
            ]
        },
        stats: {}
    };
}

/* ------------------------- اشتراك Crypto وتوجيه التطبيق ------------------------- */
function sanitizeCryptoHappLink(raw) {
    const val = String(raw || '').trim();
    if (!val) return '';
    if (/^happ:\/\//i.test(val)) return val;
    if (/^https?:\/\//i.test(val)) return `happ://add/${val}`;
    return `happ://crypt5/${val.replace(/^\/+/, '')}`;
}

function buildFeatureSubscriptionEndpoint(baseUrl, feature, rawCode, cryptoObj) {
    const cleanFeat = encodeURIComponent(String(feature || 'aim_gloo').trim());
    const cleanCode = encodeURIComponent(String(rawCode || '').trim());
    const subUrl = `${baseUrl}/api/sub/${cleanFeat}?key=${cleanCode}`;
    if (cryptoObj && cryptoObj.normalizedLink && cryptoObj.feature === feature) {
        const sep = cryptoObj.normalizedLink.includes('?') ? '&' : '?';
        return `${cryptoObj.normalizedLink}${sep}sub=${encodeURIComponent(subUrl)}${cleanCode ? `&code=${cleanCode}` : ''}`;
    }
    return subUrl;
}

/* ------------------------- قاعدة البيانات ------------------------- */
const EMPTY_SERVER_CONFIG = () => ({
    host: "proxy-eu.dripwire.cc",
    port: "443",
    username: "4242787533",
    password: "9d2ace2a47e24284",
    auth: "4242787533:9d2ace2a47e24284",
    uuid: "9d2ace2a47e24284",
    sni: "proxy-eu.dripwire.cc",
    path: "/",
    protocol: "hysteria2",
    network: "hysteria",
    security: "tls",
    fp: "chrome",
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

    if (!data.serverConfig || typeof data.serverConfig !== 'object') data.serverConfig = EMPTY_SERVER_CONFIG();
    const sc = data.serverConfig;
    const base = EMPTY_SERVER_CONFIG();
    for (const k of Object.keys(base)) {
        if (sc[k] === undefined || sc[k] === null) sc[k] = base[k];
    }
    if (!sc.password && sc.uuid) sc.password = sc.uuid;
    if (!sc.uuid && sc.password) sc.uuid = sc.password;
    if (typeof sc.updateOnOpen !== 'boolean') sc.updateOnOpen = true;
    if (typeof sc.directLink !== 'boolean') sc.directLink = true;

    if (!data.cryptoSubscription || typeof data.cryptoSubscription !== 'object') {
        data.cryptoSubscription = {
            rawLink: '',
            normalizedLink: '',
            boundCode: '',
            feature: 'aim_gloo',
            guideNote: 'استخدم الكود الخاص بك للدخول ثم افتح رابط الاشتراك في تطبيق Happ.',
            updatedAt: null
        };
    }
    if (!data.codeFeatureMap || typeof data.codeFeatureMap !== 'object' || Array.isArray(data.codeFeatureMap)) {
        data.codeFeatureMap = {};
    }
    if (typeof data.link !== 'string') data.link = '';
    if (!data.link) {
        data.link = data.links.master || Object.values(data.links).find(v => typeof v === 'string' && v.trim()) || "";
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
if (db.serverConfig && db.serverConfig.host && Object.keys(db.featureJson).length === 0) {
    for (const feat of DEFAULT_FEATURES) {
        db.featureJson[feat] = buildHappJsonConfig(db.serverConfig, feat);
    }
}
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

    const feature = String(req.params.feature || 'master').trim();
    const keyCode = String(req.query.key || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();

    let expireTs = 0;
    if (keyCode) {
        const rec = db.keys[keyCode];
        if (!rec || (rec.expiresAt && Date.now() >= rec.expiresAt)) {
            return res.status(403).json({ error: "اشتراك غير صالح أو منتهي" });
        }
        if (rec.expiresAt) expireTs = Math.floor(rec.expiresAt / 1000);
    }

    let jsonPayload = null;
    if (db.serverConfig && db.serverConfig.host) {
        jsonPayload = buildHappJsonConfig(db.serverConfig, feature);
    } else if (db.featureJson[feature]) {
        jsonPayload = db.featureJson[feature];
    }

    if (!jsonPayload) {
        return res.status(404).json({ error: "لم يتم إعداد بيانات السيرفر بعد." });
    }

    const updateOnOpen = db.serverConfig && db.serverConfig.updateOnOpen !== false;

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Profile-Title', `CR7-${feature.toUpperCase()}`);
    res.setHeader('Profile-Update-Interval', UPDATE_INTERVAL_HOURS);
    res.setHeader('Subscription-Auto-Update', updateOnOpen ? '1' : '0');
    res.setHeader('Update-On-Open', updateOnOpen ? 'true' : 'false');
    res.setHeader('Subscription-Userinfo', `upload=0; download=0; total=${TOTAL_BYTES}; expire=${expireTs}`);
    res.send(typeof jsonPayload === 'string' ? jsonPayload : JSON.stringify(jsonPayload, null, 2));
});

/* ------------------------- 3. التحقق من الكود ------------------------- */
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
    const useDirect = !db.serverConfig || db.serverConfig.directLink !== false;

    const dynamicLinks = {};
    for (const feat of DEFAULT_FEATURES) {
        const saved = db.links && db.links[feat] && String(db.links[feat]).trim();
        if (saved && !saved.includes('/api/sub/')) {
            dynamicLinks[feat] = useDirect ? ensureDirectHappUrl(saved) : saved;
        } else if ((db.serverConfig && db.serverConfig.host) || db.featureJson[feat]) {
            const subUrl = `${baseUrl}/api/sub/${feat}?key=${rawCode}`;
            dynamicLinks[feat] = useDirect ? `happ://add/${subUrl}` : subUrl;
        } else if (db.link) {
            dynamicLinks[feat] = useDirect ? ensureDirectHappUrl(db.link) : db.link;
        }
    }

    let selectedLink = "";
    if (requestedFeature && dynamicLinks[requestedFeature]) {
        selectedLink = dynamicLinks[requestedFeature];
    } else {
        selectedLink = Object.values(dynamicLinks)[0] || (useDirect ? ensureDirectHappUrl(db.link) : db.link) || "";
    }

    return res.json({
        ok: true,
        success: true,
        left,
        total: durationMs,
        link: selectedLink,
        links: dynamicLinks,
        directLink: useDirect,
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
    res.json({
        success: true,
        maint: db.maint,
        link: db.link,
        links: db.links,
        serverConfig: db.serverConfig,
        featureJson: db.featureJson,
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

    const durationMs = Math.round(hours * 3600 * 1000);
    db.keys[rawCode] = { code: formattedKey, durationMs, expiresAt: null, hwid: null };
    saveDB(db);

    res.json({ success: true, ok: true, key: formattedKey, hours, durationMs });
});

app.post('/api/admin/maintenance', requireAdmin, (req, res) => {
    db.maint.on = !!(req.body && req.body.on);
    if (req.body && typeof req.body.msg === 'string' && req.body.msg.trim()) {
        db.maint.msg = req.body.msg.trim();
    }
    saveDB(db);
    res.json({ success: true, maint: db.maint });
});

app.post('/api/admin/links', requireAdmin, (req, res) => {
    const baseUrl = baseUrlOf(req);

    if (req.body && req.body.serverConfig && typeof req.body.serverConfig === 'object') {
        const src = req.body.serverConfig;
        const usr = String(src.username || '').trim();
        const pwd = String(src.password || src.uuid || '').trim();
        const authStr = String(src.auth || (usr && pwd ? `${usr}:${pwd}` : pwd)).trim();

        db.serverConfig = {
            host: String(src.host || '').trim(),
            port: String(src.port || '443').trim(),
            username: usr,
            password: pwd,
            auth: authStr,
            uuid: pwd,
            sni: String(src.sni || '').trim(),
            path: String(src.path || '/').trim() || '/',
            protocol: String(src.protocol || 'vless').trim().toLowerCase(),
            network: String(src.network || 'ws').trim().toLowerCase(),
            security: String(src.security || 'tls').trim().toLowerCase(),
            fp: String(src.fp || 'chrome').trim(),
            updateOnOpen: src.updateOnOpen !== false,
            directLink: src.directLink !== false
        };

        if (db.serverConfig.host) {
            for (const feat of DEFAULT_FEATURES) {
                db.featureJson[feat] = buildHappJsonConfig(db.serverConfig, feat);
                const rawSub = `${baseUrl}/api/sub/${feat}`;
                db.links[feat] = db.serverConfig.directLink ? `happ://add/${rawSub}` : rawSub;
            }
            db.link = db.links.aim_gloo || db.link;
        }
    }

    if (req.body && req.body.links && typeof req.body.links === 'object') {
        const directLink = !db.serverConfig || db.serverConfig.directLink !== false;
        for (const [k, v] of Object.entries(req.body.links)) {
            if (typeof v === 'string' && v.trim()) {
                db.links[k] = directLink ? ensureDirectHappUrl(v.trim()) : v.trim();
            }
        }
    }

    if (req.body && typeof req.body.link === 'string' && req.body.link.trim()) {
        const directLink = !db.serverConfig || db.serverConfig.directLink !== false;
        db.link = directLink ? ensureDirectHappUrl(req.body.link.trim()) : req.body.link.trim();
    }

    saveDB(db);
    res.json({ success: true, link: db.link, links: db.links, featureJson: db.featureJson });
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
    db = restored;
    saveDB(db);
    res.json({ success: true });
});


app.post('/api/admin/crypto-sub', requireAdmin, (req, res) => {
    const rawLink = String((req.body && req.body.rawLink) || '').trim();
    const normalizedLink = sanitizeCryptoHappLink((req.body && req.body.normalizedLink) || rawLink);
    const boundCode = String((req.body && req.body.boundCode) || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    const feature = String((req.body && req.body.feature) || 'aim_gloo').trim();
    const guideNote = String((req.body && req.body.guideNote) || '').trim() ||
        'تم حفظ اشتراك Crypto بنجاح. أدخل كودك للوصول إلى الميزة وفتح تطبيق Happ.';

    if (!normalizedLink) {
        return res.json({ success: false, error: "رابط اشتراك Crypto أو Happ مطلوب." });
    }

    db.cryptoSubscription = {
        rawLink: rawLink || normalizedLink,
        normalizedLink,
        boundCode,
        feature,
        guideNote,
        updatedAt: Date.now()
    };

    if (boundCode) {
        db.codeFeatureMap[boundCode] = {
            feature,
            cryptoLink: normalizedLink,
            guideNote,
            updatedAt: Date.now()
        };
        if (db.keys[boundCode]) {
            db.keys[boundCode].assignedFeature = feature;
            db.keys[boundCode].cryptoLink = normalizedLink;
        }
    }

    const baseUrl = baseUrlOf(req);
    const useDirect = !db.serverConfig || db.serverConfig.directLink !== false;
    const subUrl = `${baseUrl}/api/sub/${encodeURIComponent(feature)}${boundCode ? `?key=${boundCode}` : ''}`;
    db.links[feature] = useDirect ? `happ://add/${subUrl}` : subUrl;
    db.link = db.links[feature];

    saveDB(db);
    res.json({
        success: true,
        cryptoSubscription: db.cryptoSubscription,
        links: db.links,
        link: db.link
    });
});

app.get('/api/guide', apiLimiter, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const rawCode = String(req.query.code || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    const mapped = (rawCode && db.codeFeatureMap && db.codeFeatureMap[rawCode]) || null;
    const activeFeature = (mapped && mapped.feature) || (db.cryptoSubscription && db.cryptoSubscription.feature) || 'aim_gloo';
    const baseUrl = baseUrlOf(req);
    const launchUrl = buildFeatureSubscriptionEndpoint(baseUrl, activeFeature, rawCode, db.cryptoSubscription);

    res.json({
        ok: true,
        success: true,
        code: rawCode || null,
        feature: activeFeature,
        guideNote: (mapped && mapped.guideNote) ||
            (db.cryptoSubscription && db.cryptoSubscription.guideNote) ||
            'أدخل كود الدخول الخاص بك ثم اضغط لفتح الميزة في تطبيق Happ.',
        happLaunchUrl: launchUrl,
        hasCryptoSubscription: !!(db.cryptoSubscription && db.cryptoSubscription.normalizedLink)
    });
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
