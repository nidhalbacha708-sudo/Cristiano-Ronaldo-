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

// السماح بطلبات CORS وتمرير ترويسات التحديث لتطبيق Happ
app.use((req, res, next) => {
    res.header("Access-Control-Allow-Origin", "*");
    res.header("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, x-admin-pass");
    res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.header("Access-Control-Expose-Headers", "Profile-Title, Profile-Update-Interval, Subscription-Userinfo, Subscription-Auto-Update, Update-On-Open");
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

const DEFAULT_FEATURES = [
    'aim_gloo',
    'hs_medkit_revive',
    'aim_climb',
    'neck_medkit_revive'
];

// إبقاء الرابط بصيغة http/https نظيفة بدون happ://
function cleanHttpUrl(rawUrl) {
    let clean = String(rawUrl || '').trim();
    if (!clean) return '';
    if (clean.startsWith('happ://add/')) {
        clean = clean.slice('happ://add/'.length);
    }
    return clean;
}

// بناء كود JSON قياسي 100% متوافق مع نواة Xray-core / Happ بدون أي حقول تسبب خطأ في النواة
function buildHappJsonConfig(serverInfo, featureKey) {
    const host = (serverInfo.host || '').trim();
    const port = parseInt(serverInfo.port, 10);
    const username = (serverInfo.username || '').trim();
    const password = (serverInfo.password || serverInfo.uuid || '').trim();
    const sni = (serverInfo.sni || host).trim();
    const wsPath = (serverInfo.path || '').trim();
    const protocol = (serverInfo.protocol || 'vless').toLowerCase();
    const network = (serverInfo.network || 'ws').toLowerCase();
    const security = (serverInfo.security || 'tls').toLowerCase();
    const fingerprint = (serverInfo.fp || 'chrome').trim();
    const publicKey = (serverInfo.publicKey || '').trim();
    const shortId = (serverInfo.shortId || '').trim();

    if (!host || !port || isNaN(port)) {
        return null;
    }

    const featureMeta = {
        aim_gloo: {
            dns: ["1.1.1.1", "1.0.0.1"],
            strategy: "IPIfNonMatch"
        },
        hs_medkit_revive: {
            dns: ["8.8.8.8", "8.8.4.4"],
            strategy: "AsIs"
        },
        aim_climb: {
            dns: ["1.0.0.1", "1.1.1.1"],
            strategy: "IPIfNonMatch"
        },
        neck_medkit_revive: {
            dns: ["9.9.9.9", "149.112.112.112"],
            strategy: "AsIs"
        }
    };

    const meta = featureMeta[featureKey] || {
        dns: ["1.1.1.1", "8.8.8.8"],
        strategy: "IPIfNonMatch"
    };

    let outboundSettings = {};
    if (protocol === 'trojan') {
        outboundSettings = {
            servers: [
                {
                    address: host,
                    port: port,
                    password: password
                }
            ]
        };
    } else if (protocol === 'socks') {
        const serverObj = {
            address: host,
            port: port
        };
        if (username && password) {
            serverObj.users = [{ user: username, pass: password }];
        }
        outboundSettings = {
            servers: [serverObj]
        };
    } else if (protocol === 'vmess') {
        outboundSettings = {
            vnext: [
                {
                    address: host,
                    port: port,
                    users: [
                        {
                            id: password,
                            alterId: 0,
                            security: "auto"
                        }
                    ]
                }
            ]
        };
    } else {
        // VLESS
        outboundSettings = {
            vnext: [
                {
                    address: host,
                    port: port,
                    users: [
                        {
                            id: password,
                            encryption: "none"
                        }
                    ]
                }
            ]
        };
    }

    // تحديد التشفير الصحيح لتجنب خطأ نواة Xray (مثلاً REALITY بدون publicKey يرفضه Xray)
    let effectiveSecurity = (protocol === 'socks') ? 'none' : security;
    if (effectiveSecurity === 'reality' && !publicKey) {
        effectiveSecurity = 'tls';
    }

    const streamSettings = {
        network: network,
        security: effectiveSecurity
    };

    if (effectiveSecurity === 'tls') {
        streamSettings.tlsSettings = {
            serverName: sni,
            allowInsecure: true,
            fingerprint: fingerprint
        };
    } else if (effectiveSecurity === 'reality') {
        streamSettings.realitySettings = {
            serverName: sni,
            fingerprint: fingerprint,
            publicKey: publicKey,
            shortId: shortId,
            spiderX: "/"
        };
    }

    if (network === 'ws') {
        const wsObj = {
            path: wsPath || "/"
        };
        if (sni) {
            wsObj.headers = { Host: sni };
        }
        streamSettings.wsSettings = wsObj;
    } else if (network === 'grpc') {
        streamSettings.grpcSettings = {
            serviceName: wsPath ? wsPath.replace(/^\//, '') : "",
            multiMode: true
        };
    }

    const outbound = {
        tag: "proxy",
        protocol: protocol,
        settings: outboundSettings,
        streamSettings: streamSettings
    };

    // هيكل Xray JSON صارم وصحيح 100% بدون أي حقول غير مدعومة تسبب خطأ في النواة
    return {
        log: {
            loglevel: "warning"
        },
        dns: {
            servers: meta.dns
        },
        outbounds: [
            outbound,
            {
                tag: "direct",
                protocol: "freedom"
            },
            {
                tag: "block",
                protocol: "blackhole"
            }
        ],
        routing: {
            domainStrategy: meta.strategy,
            rules: [
                {
                    type: "field",
                    ip: ["geoip:private"],
                    outboundTag: "direct"
                },
                {
                    type: "field",
                    domain: [
                        "geosite:category-ads-all",
                        "domain:crashlytics.com",
                        "domain:app-measurement.com"
                    ],
                    outboundTag: "block"
                },
                {
                    type: "field",
                    network: "tcp,udp",
                    outboundTag: "proxy"
                }
            ]
        }
    };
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
            keys: {},
            maint: {
                on: false,
                msg: "نقوم بأعمال الصيانة. كل شيء متوقف مؤقتاً حتى نعود."
            },
            link: "",
            links: {},
            serverConfig: {
                host: "",
                port: "",
                username: "",
                password: "",
                uuid: "",
                sni: "",
                path: "",
                protocol: "vless",
                network: "ws",
                security: "tls",
                fp: "chrome",
                bodySubLink: ""
            },
            featureJson: {}
        };
    }
    if (!data.keys || typeof data.keys !== 'object') data.keys = {};
    if (!data.links || typeof data.links !== 'object') data.links = {};
    if (!data.serverConfig || typeof data.serverConfig !== 'object') {
        data.serverConfig = {
            host: "",
            port: "",
            username: "",
            password: "",
            uuid: "",
            sni: "",
            path: "",
            protocol: "vless",
            network: "ws",
            security: "tls",
            fp: "chrome",
            bodySubLink: ""
        };
    }
    if (!data.serverConfig.password && data.serverConfig.uuid) {
        data.serverConfig.password = data.serverConfig.uuid;
    }
    if (typeof data.serverConfig.bodySubLink !== 'string') {
        data.serverConfig.bodySubLink = typeof data.link === 'string' ? cleanHttpUrl(data.link) : "";
    }
    if (!data.featureJson || typeof data.featureJson !== 'object') data.featureJson = {};
    if (typeof data.link !== 'string') {
        data.link = data.serverConfig.bodySubLink || "";
    } else {
        data.link = cleanHttpUrl(data.link);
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

// 2. مسار تقديم ملف JSON لتطبيق Happ بصيغة http/https مباشرة مع التحديث التلقائي
app.get('/api/sub/:feature', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');

    const feature = String(req.params.feature || 'master').trim();
    const keyCode = String(req.query.key || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();

    let expireUnix = 0;
    if (keyCode) {
        const rec = db.keys[keyCode];
        if (!rec || (rec.expiresAt && Date.now() >= rec.expiresAt)) {
            return res.status(403).json({ error: "اشتراك غير صالح أو منتهي" });
        }
        if (rec.expiresAt) {
            expireUnix = Math.floor(rec.expiresAt / 1000);
        }
    }

    const titleMap = {
        aim_gloo: "CR7-AIMBOT-GLOO",
        hs_medkit_revive: "CR7-HEADSHOT-MEDKIT",
        aim_climb: "CR7-AIMBOT-CLIMB",
        neck_medkit_revive: "CR7-AIMNECK-REVIVE"
    };
    const profileTitle = titleMap[feature] || `CR7-${feature.toUpperCase()}`;

    // إذا تم إدخال رابط اشتراك بودي حقيقي في لوحة الأدمن، نقوم بجلبه وتمريره مع ترويسات التحديث التلقائي
    const bodySubLink = cleanHttpUrl((db.serverConfig && db.serverConfig.bodySubLink) || db.link || "");
    if (bodySubLink && (bodySubLink.startsWith('http://') || bodySubLink.startsWith('https://')) && !bodySubLink.includes('/api/sub/')) {
        try {
            const upstream = await fetch(bodySubLink, {
                headers: {
                    'User-Agent': req.headers['user-agent'] || 'Happ/1.0'
                }
            });
            const bodyText = await upstream.text();
            const contentType = upstream.headers.get('content-type') || 'text/plain; charset=utf-8';
            res.setHeader('Content-Type', contentType);
            res.setHeader('Profile-Title', profileTitle);
            res.setHeader('Profile-Update-Interval', '1');
            res.setHeader('Subscription-Auto-Update', '1');
            res.setHeader('Update-On-Open', 'true');
            res.setHeader('Subscription-Userinfo', upstream.headers.get('subscription-userinfo') || `upload=0; download=0; total=107374182400; expire=${expireUnix}`);
            return res.status(upstream.status).send(bodyText);
        } catch (err) {
            console.error('Upstream body sub fetch error:', err.message);
        }
    }

    let jsonPayload = null;
    if (db.serverConfig && db.serverConfig.host && db.serverConfig.port) {
        jsonPayload = buildHappJsonConfig(db.serverConfig, feature);
    } else if (db.featureJson[feature]) {
        jsonPayload = db.featureJson[feature];
    }

    if (!jsonPayload) {
        return res.status(404).json({ error: "لم يتم إعداد بيانات السيرفر أو رابط اشتراك البودي بعد." });
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Profile-Title', profileTitle);
    res.setHeader('Profile-Update-Interval', '1');
    res.setHeader('Subscription-Auto-Update', '1');
    res.setHeader('Update-On-Open', 'true');
    res.setHeader('Subscription-Userinfo', `upload=0; download=0; total=107374182400; expire=${expireUnix}`);
    res.send(typeof jsonPayload === 'string' ? jsonPayload : JSON.stringify(jsonPayload, null, 2));
});

// 3. مسار التحقق من المفتاح وإرجاع روابط http/https النظيفة للبانل (تتسجل أوتوماتيكياً في JSON عند فتح المميزات)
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
    const requestedFeature = String(req.body.link || req.body.feature || '').trim();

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
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    const hostHeader = req.get('host');
    const baseUrl = `${proto}://${hostHeader}`;

    const bodySubLink = cleanHttpUrl((db.serverConfig && db.serverConfig.bodySubLink) || db.link || '');

    // توليد روابط http/https نظيفة لكل ميزة في البانل
    const dynamicLinks = {};
    for (const feat of DEFAULT_FEATURES) {
        if (bodySubLink || (db.serverConfig && db.serverConfig.host && db.serverConfig.port) || db.featureJson[feat]) {
            dynamicLinks[feat] = `${baseUrl}/api/sub/${feat}?key=${rawCode}`;
        }
    }

    let selectedLink = "";
    if (requestedFeature && dynamicLinks[requestedFeature]) {
        selectedLink = dynamicLinks[requestedFeature];
    } else {
        selectedLink = Object.values(dynamicLinks)[0] || bodySubLink || "";
    }

    return res.json({
        ok: true,
        success: true,
        left: left,
        total: record.durationMs,
        link: selectedLink,
        links: dynamicLinks,
        updateOnOpen: true
    });
});

// 4. مسارات لوحة الإدارة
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

// حفظ رابط اشتراك البودي ومعلومات السيرفر وتوليد JSON نظيف بصيغة http/https
app.post('/api/admin/links', requireAdmin, (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    const baseUrl = `${proto}://${req.get('host')}`;

    if (req.body.serverConfig && typeof req.body.serverConfig === 'object') {
        const pwd = String(req.body.serverConfig.password || req.body.serverConfig.uuid || '').trim();
        const bodySub = cleanHttpUrl(req.body.serverConfig.bodySubLink || req.body.link || '');

        db.serverConfig = {
            host: String(req.body.serverConfig.host || '').trim(),
            port: String(req.body.serverConfig.port || '').trim(),
            username: String(req.body.serverConfig.username || '').trim(),
            password: pwd,
            uuid: pwd,
            sni: String(req.body.serverConfig.sni || '').trim(),
            path: String(req.body.serverConfig.path || '').trim(),
            protocol: String(req.body.serverConfig.protocol || 'vless').trim(),
            network: String(req.body.serverConfig.network || 'ws').trim(),
            security: String(req.body.serverConfig.security || 'tls').trim(),
            fp: String(req.body.serverConfig.fp || 'chrome').trim(),
            bodySubLink: bodySub
        };

        db.link = bodySub;

        if (db.serverConfig.host && db.serverConfig.port) {
            for (const feat of DEFAULT_FEATURES) {
                const built = buildHappJsonConfig(db.serverConfig, feat);
                if (built) {
                    db.featureJson[feat] = built;
                }
                db.links[feat] = `${baseUrl}/api/sub/${feat}`;
            }
            if (!db.link) {
                db.link = db.links.aim_gloo;
            }
        } else if (bodySub) {
            for (const feat of DEFAULT_FEATURES) {
                db.links[feat] = `${baseUrl}/api/sub/${feat}`;
            }
        }
    }

    if (typeof req.body.link === 'string') {
        db.link = cleanHttpUrl(req.body.link);
        if (db.serverConfig) {
            db.serverConfig.bodySubLink = db.link;
        }
    }

    saveDB(db);
    res.json({
        success: true,
        link: db.link,
        links: db.links,
        featureJson: db.featureJson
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
    saveDB(db);
    res.json({ success: true });
});

const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`CR7 Server running on http://0.0.0.0:${PORT} | DB: ${DB_FILE}`);
});

process.on('SIGTERM', () => {
    server.close(() => process.exit(0));
});
