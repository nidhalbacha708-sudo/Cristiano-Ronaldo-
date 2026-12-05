const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// كلمة مرور لوحة الإدارة
const ADMIN_PASSWORD = process.env.ADMIN_PASS || "CR7ADMIN2026";

// مسار حفظ البيانات
const DATA_DIR = process.env.DATA_DIR || (fs.existsSync('/data') ? '/data' : __dirname);
const DB_FILE = path.join(DATA_DIR, 'db.json');

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// السماح بطلبات CORS
app.use((req, res, next) => {
    res.header("Access-Control-Allow-Origin", "*");
    res.header("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, x-admin-pass");
    res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

// تنظيف JSON من خيار allowInsecure القديم المتسبب في خطأ Xray/Happ
function sanitizeConfigJson(cfg) {
    if (!cfg || typeof cfg !== 'object') return cfg;
    const clean = JSON.parse(JSON.stringify(cfg));
    function walk(node) {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) return node.forEach(walk);
        delete node.allowInsecure;
        delete node.allow_insecure;
        Object.values(node).forEach(walk);
    }
    walk(clean);
    return clean;
}

// بناء JSON نظيف ومتوافق مع Happ من بيانات السيرفر (اسم مستخدم وكلمة مرور)
function buildCleanFeatureJson(srv = {}, featureTag = 'aim_gloo') {
    const protocol = (srv.protocol || 'socks').toLowerCase();
    const port = parseInt(srv.port, 10) || 443;
    const host = (srv.host || '').trim();
    const user = (srv.username || '').trim();
    const pass = (srv.password || srv.uuid || '').trim();
    const network = (srv.network || 'tcp').toLowerCase();
    const sni = (srv.sni || host).trim();

    let outbound = {
        tag: "proxy",
        protocol: protocol,
        settings: {},
        streamSettings: {
            network: network,
            security: (port === 443 || sni) && protocol !== 'socks' ? "tls" : "none"
        }
    };

    if (protocol === 'socks' || protocol === 'http') {
        outbound.settings = {
            servers: [{
                address: host,
                port: port,
                users: (user || pass) ? [{ user: user, pass: pass }] : []
            }]
        };
    } else if (protocol === 'vless') {
        outbound.settings = {
            vnext: [{
                address: host,
                port: port,
                users: [{ id: pass || user, encryption: "none" }]
            }]
        };
    } else if (protocol === 'vmess') {
        outbound.settings = {
            vnext: [{
                address: host,
                port: port,
                users: [{ id: pass || user, alterId: 0, security: "auto" }]
            }]
        };
    } else if (protocol === 'trojan') {
        outbound.settings = {
            servers: [{
                address: host,
                port: port,
                password: pass || user
            }]
        };
    }

    if (outbound.streamSettings.security === 'tls') {
        outbound.streamSettings.tlsSettings = {
            serverName: sni
        };
    }

    if (network === 'ws') {
        outbound.streamSettings.wsSettings = {
            path: srv.path || '/',
            headers: sni ? { Host: sni } : {}
        };
    } else if (network === 'grpc') {
        outbound.streamSettings.grpcSettings = {
            serviceName: (srv.path || '').replace(/^\//, '') || 'grpc'
        };
    }

    return {
        remarks: `CR7-${featureTag.toUpperCase()}`,
        log: { loglevel: "warning" },
        outbounds: [
            outbound,
            { tag: "direct", protocol: "freedom" },
            { tag: "block", protocol: "blackhole" }
        ]
    };
}

function getBaseUrl(req) {
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    const host = req.headers['x-forwarded-host'] || req.get('host') || '';
    return host ? `${proto}://${host}` : '';
}

function loadDB() {
    let data = null;
    try {
        if (fs.existsSync(DB_FILE)) {
            data = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
        }
    } catch (e) {
        console.error('DB Load Error:', e);
    }
    if (!data || typeof data !== 'object') {
        data = {
            keys: {
                "CR7ADMINDEMOKEY": {
                    code: "CR7-ADMIN-DEMO-KEY",
                    durationMs: 7 * 24 * 3600 * 1000,
                    expiresAt: null,
                    hwid: null
                }
            },
            maint: {
                on: false,
                msg: "نقوم بأعمال الصيانة. كل شيء متوقف مؤقتاً حتى نعود."
            },
            serverConfig: {
                protocol: 'socks',
                network: 'tcp',
                host: '',
                port: '443',
                username: '',
                password: '',
                sni: '',
                path: '/',
                autoCloseHapp: true,
                autoUpdate: true,
                hideSettings: true,
                updateInterval: 1,
                locked: false
            },
            links: {
                aim_gloo: '',
                hs_medkit_revive: '',
                aim_climb: '',
                neck_medkit_revive: ''
            },
            featureJson: {},
            link: ""
        };
    }
    if (!data.serverConfig) data.serverConfig = {};
    if (!data.links) data.links = {};
    if (!data.featureJson) data.featureJson = {};
    if (typeof data.link !== 'string') {
        data.link = (data.links && (data.links.aim_gloo || data.links.master || Object.values(data.links).find(v => typeof v === 'string' && v.trim()))) || "";
    }
    return data;
}

function saveDB(data) {
    try {
        if (!fs.existsSync(DATA_DIR)) {
            fs.mkdirSync(DATA_DIR, { recursive: true });
        }
        fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
    } catch (e) {
        console.error('DB Save Error:', e);
    }
}

let db = loadDB();

// بوابة التحقق من كلمة مرور الإدارة
function requireAdmin(req, res, next) {
    const pass = req.headers['x-admin-pass'] || req.body.adminPass;
    if (pass !== ADMIN_PASSWORD) {
        return res.status(401).json({ success: false, error: "كلمة مرور الإدارة غير صحيحة!" });
    }
    next();
}

app.get('/_next/*', (req, res) => {
    res.type('application/javascript').send('// Next.js chunk bypassed');
});

app.use(express.static(path.join(__dirname, 'public')));
app.use(express.static(__dirname));

app.get(['/assets/image_0_67715.webp', '/logo.webp', '/logo.png', '/logo.jpg', '/logo.jpeg', '/logo.svg'], (req, res, next) => {
    const publicDir = path.join(__dirname, 'public');
    const candidates = [
        path.basename(req.path),
        'logo.webp', 'logo.png', 'logo.jpg', 'logo.jpeg', 'logo.svg',
        'image_0_67715.webp'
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

// 1. مسار حالة الصيانة
app.get('/api/maint', (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
        on: !!db.maint.on,
        msg: db.maint.msg
    });
});

// 2. مسار اشتراك Happ المباشر (يفعل التحديث التلقائي ويقفل الكونفيغ ويرسل JSON نظيفاً)
app.get('/api/sub/:feature', (req, res) => {
    const feature = req.params.feature || 'aim_gloo';
    const srv = db.serverConfig || {};
    const rawCfg = (db.featureJson && db.featureJson[feature])
        ? db.featureJson[feature]
        : buildCleanFeatureJson(srv, feature);
    const cleanCfg = sanitizeConfigJson(rawCfg);

    const title = `CR7-${feature.toUpperCase()}`;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('profile-title', `base64:${Buffer.from(title).toString('base64')}`);
    if (srv.autoUpdate !== false) {
        res.setHeader('profile-update-interval', String(srv.updateInterval || 1));
    }
    if (srv.hideSettings !== false) {
        res.setHeader('hide-settings', '1');
    }
    res.send(JSON.stringify(cleanCfg, null, 2));
});

// 3. مسار التحقق من المفتاح وربط الجهاز وإرسال الروابط إلى index.html
app.post(['/api/redeem', '/api/login', '/api/verify'], (req, res) => {
    res.setHeader('Cache-Control', 'no-store');

    if (db.maint.on) {
        return res.json({
            ok: false,
            success: false,
            error: db.maint.msg || "الموقع تحت الصيانة حالياً."
        });
    }

    const inputCode = req.body.code || req.body.key || req.body.license || '';
    const rawCode = String(inputCode).replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    const hwid = String(req.body.hwid || req.headers['user-agent'] || 'WEB-CLIENT').trim();

    if (!rawCode || rawCode.length < 13) {
        return res.json({ ok: false, success: false, error: "أدخل مفتاح الدخول كاملاً." });
    }

    const record = db.keys[rawCode];
    if (!record) {
        return res.json({ ok: false, success: false, error: "مفتاح الدخول غير صحيح أو غير موجود." });
    }

    const now = Date.now();

    if (!record.expiresAt) {
        record.expiresAt = now + record.durationMs;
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
    const baseUrl = getBaseUrl(req);
    const features = ['aim_gloo', 'hs_medkit_revive', 'aim_climb', 'neck_medkit_revive'];
    const resolvedLinks = {};
    features.forEach(f => {
        if (db.links && db.links[f]) {
            resolvedLinks[f] = db.links[f];
        } else if (baseUrl) {
            resolvedLinks[f] = `happ://add/${baseUrl}/api/sub/${f}`;
        } else {
            resolvedLinks[f] = db.link || '';
        }
    });

    const activeLink = resolvedLinks.aim_gloo || (db.link || '').trim();

    return res.json({
        ok: true,
        success: true,
        left: left,
        total: record.durationMs,
        autoCloseHapp: db.serverConfig ? db.serverConfig.autoCloseHapp !== false : true,
        link: activeLink,
        links: resolvedLinks
    });
});

// 4. مسارات لوحة الإدارة
app.get('/api/admin/settings', requireAdmin, (req, res) => {
    const features = ['aim_gloo', 'hs_medkit_revive', 'aim_climb', 'neck_medkit_revive'];
    features.forEach(f => {
        if (!db.featureJson[f]) {
            db.featureJson[f] = buildCleanFeatureJson(db.serverConfig, f);
        } else {
            db.featureJson[f] = sanitizeConfigJson(db.featureJson[f]);
        }
    });

    res.json({
        success: true,
        maint: db.maint,
        serverConfig: db.serverConfig,
        link: db.link,
        links: db.links,
        featureJson: db.featureJson,
        keys: Object.values(db.keys),
        storagePath: DB_FILE
    });
});

app.post('/api/admin/generate', requireAdmin, (req, res) => {
    const hours = parseFloat(req.body.hours) || 1;
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const part = () => Array.from({ length: 4 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');

    const formattedKey = `CR7-${part()}-${part()}-${part()}`;
    const rawCode = formattedKey.replace(/-/g, '').toUpperCase();
    const durationMs = Math.round(hours * 3600 * 1000);

    db.keys[rawCode] = {
        code: formattedKey,
        durationMs: durationMs,
        expiresAt: null,
        hwid: null
    };
    saveDB(db);

    res.json({ success: true, key: formattedKey, hours });
});

app.post('/api/admin/maintenance', requireAdmin, (req, res) => {
    db.maint.on = !!req.body.on;
    if (typeof req.body.msg === 'string' && req.body.msg.trim()) {
        db.maint.msg = req.body.msg.trim();
    }
    saveDB(db);
    res.json({ success: true, maint: db.maint });
});

app.post('/api/admin/links', requireAdmin, (req, res) => {
    if (req.body.serverConfig && typeof req.body.serverConfig === 'object') {
        db.serverConfig = { ...db.serverConfig, ...req.body.serverConfig };
    }

    const baseUrl = getBaseUrl(req);
    const features = ['aim_gloo', 'hs_medkit_revive', 'aim_climb', 'neck_medkit_revive'];

    features.forEach(f => {
        if (req.body.customJson && f === 'aim_gloo') {
            db.featureJson[f] = sanitizeConfigJson(req.body.customJson);
        } else {
            db.featureJson[f] = buildCleanFeatureJson(db.serverConfig, f);
        }
    });

    const incomingLinks = (req.body.links && typeof req.body.links === 'object') ? req.body.links : {};
    features.forEach(f => {
        const manual = (incomingLinks[f] || '').trim();
        if (manual && !manual.includes('/api/sub/')) {
            db.links[f] = manual;
        } else if (baseUrl) {
            db.links[f] = `happ://add/${baseUrl}/api/sub/${f}`;
        } else {
            db.links[f] = manual;
        }
    });

    db.link = db.links.aim_gloo || '';
    saveDB(db);

    res.json({
        success: true,
        serverConfig: db.serverConfig,
        links: db.links,
        featureJson: db.featureJson,
        link: db.link
    });
});

app.post('/api/admin/key-action', requireAdmin, (req, res) => {
    const rawCode = String(req.body.code || '').replace(/-/g, '').toUpperCase();
    const action = req.body.action;

    if (!db.keys[rawCode]) {
        return res.json({ success: false, error: "الكود غير موجود" });
    }

    if (action === 'delete') {
        delete db.keys[rawCode];
    } else if (action === 'reset') {
        db.keys[rawCode].hwid = null;
    }
    saveDB(db);
    res.json({ success: true });
});

app.get('/api/admin/backup', requireAdmin, (req, res) => {
    res.json({ success: true, backup: db });
});

app.post('/api/admin/restore', requireAdmin, (req, res) => {
    const incoming = req.body.backup;
    if (!incoming || typeof incoming !== 'object' || !incoming.keys) {
        return res.json({ success: false, error: "ملف النسخة الاحتياطية غير صالح!" });
    }
    db = incoming;
    if (!db.serverConfig) db.serverConfig = {};
    if (!db.links) db.links = {};
    if (!db.featureJson) db.featureJson = {};
    if (typeof db.link !== 'string') {
        db.link = (db.links && (db.links.aim_gloo || db.links.master || Object.values(db.links).find(v => typeof v === 'string' && v.trim()))) || "";
    }
    saveDB(db);
    res.json({ success: true });
});

const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`CR7 Server running on http://0.0.0.0:${PORT} | DB: ${DB_FILE}`);
});

process.on('SIGTERM', () => {
    server.close(() => process.exit(0));
});
