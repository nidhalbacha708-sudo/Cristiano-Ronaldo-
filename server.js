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

const DEFAULT_FEATURES = [
    'aim_gloo',
    'hs_medkit_revive',
    'aim_climb',
    'neck_medkit_revive'
];

// تحويل أي رابط اشتراك إلى رابط happ://crypt5 مباشر لتطبيق Happ
function ensureDirectHappUrl(rawUrl) {
    const clean = String(rawUrl || '').trim();
    if (!clean) return '';
    if (clean.startsWith('happ://crypt5')) return clean;
    if (clean.startsWith('happ://add/')) {
        return `happ://crypt5/${clean.slice('happ://add/'.length)}`;
    }
    if (clean.startsWith('happ://')) {
        return `happ://crypt5/${clean.slice('happ://'.length)}`;
    }
    if (clean.startsWith('http://') || clean.startsWith('https://')) {
        return `happ://crypt5/${clean}`;
    }
    return `happ://crypt5/${clean}`;
}

// بناء كود JSON كامل ومتوافق 100% مع Xray / Happ مع دعم TLS الكامل وقواعد حجب الاتصال الكاملة
function buildHappJsonConfig(serverInfo, featureKey) {
    const host = (serverInfo.host || '').trim();
    const port = parseInt(serverInfo.port, 10) || 443;
    const username = (serverInfo.username || '').trim();
    const password = (serverInfo.password || serverInfo.uuid || '').trim();
    const sni = (serverInfo.sni || host).trim();
    const wsPath = (serverInfo.path || '/').trim() || '/';
    const protocol = (serverInfo.protocol || 'vless').toLowerCase();
    const network = (serverInfo.network || 'ws').toLowerCase();
    const security = (serverInfo.security || 'tls').toLowerCase();
    const fingerprint = (serverInfo.fp || 'chrome').trim() || 'chrome';

    // قواعد حجب الاتصال وتوجيه البورتات/الدومينات الكاملة لكل ميزة في اللعبة
    const featureProfiles = {
        aim_gloo: {
            tag: "CR7-AIMBOT-GLOO",
            dns: ["1.1.1.1", "1.0.0.1"],
            strategy: "IPIfNonMatch",
            domainMatcher: "hybrid",
            blockTcpPorts: "80,443,8080,8443",
            blockUdpPorts: "443,53",
            proxyPorts: "10000-65535,30000-45000",
            blockDomains: [
                "geosite:category-ads-all",
                "domain:crashlytics.com",
                "domain:app-measurement.com",
                "domain:firebaselogging.googleapis.com"
            ]
        },
        hs_medkit_revive: {
            tag: "CR7-HEADSHOT-MEDKIT",
            dns: ["8.8.8.8", "8.8.4.4"],
            strategy: "AsIs",
            domainMatcher: "hybrid",
            blockTcpPorts: "80,8080",
            blockUdpPorts: "443",
            proxyPorts: "10000-65535,20000-50000",
            blockDomains: [
                "geosite:category-ads-all",
                "domain:crashlytics.com",
                "domain:sentry.io"
            ]
        },
        aim_climb: {
            tag: "CR7-AIMBOT-CLIMB",
            dns: ["1.0.0.1", "1.1.1.1"],
            strategy: "IPIfNonMatch",
            domainMatcher: "hybrid",
            blockTcpPorts: "80,443,8080",
            blockUdpPorts: "443",
            proxyPorts: "10000-65535",
            blockDomains: [
                "geosite:category-ads-all",
                "domain:crashlytics.com",
                "domain:app-measurement.com"
            ]
        },
        neck_medkit_revive: {
            tag: "CR7-AIMNECK-REVIVE",
            dns: ["9.9.9.9", "149.112.112.112"],
            strategy: "AsIs",
            domainMatcher: "hybrid",
            blockTcpPorts: "80,8080,8443",
            blockUdpPorts: "443",
            proxyPorts: "10000-65535",
            blockDomains: [
                "geosite:category-ads-all",
                "domain:crashlytics.com",
                "domain:firebaselogging.googleapis.com"
            ]
        }
    };

    const meta = featureProfiles[featureKey] || {
        tag: "CR7-MASTER",
        dns: ["1.1.1.1", "8.8.8.8"],
        strategy: "IPIfNonMatch",
        domainMatcher: "hybrid",
        blockTcpPorts: "80,8080",
        blockUdpPorts: "443",
        proxyPorts: "10000-65535",
        blockDomains: ["geosite:category-ads-all"]
    };

    // بناء إعدادات Outbound صحيحة 100% حسب البروتوكول
    let outboundSettings = {};
    if (protocol === 'trojan') {
        outboundSettings = {
            servers: [
                {
                    address: host,
                    port: port,
                    password: password,
                    ...(username ? { email: username } : {})
                }
            ]
        };
    } else if (protocol === 'socks') {
        outboundSettings = {
            servers: [
                {
                    address: host,
                    port: port,
                    ...(username && password ? { users: [{ user: username, pass: password }] } : {})
                }
            ]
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
                            security: "auto",
                            ...(username ? { email: username } : {})
                        }
                    ]
                }
            ]
        };
    } else {
        // VLESS (الافتراضي)
        outboundSettings = {
            vnext: [
                {
                    address: host,
                    port: port,
                    users: [
                        {
                            id: password,
                            encryption: "none",
                            ...(username ? { email: username } : {})
                        }
                    ]
                }
            ]
        };
    }

    // إعدادات TLS و Stream الكاملة لتشغيل اللعبة بدون تقطيع أو رفض شهادة
    const effectiveSecurity = (protocol === 'socks') ? 'none' : security;
    const streamSettings = {
        network: network,
        security: effectiveSecurity,
        sockopt: {
            tcpFastOpen: true,
            tcpNoDelay: true,
            tcpKeepAliveInterval: 15
        }
    };

    if (effectiveSecurity === 'tls') {
        streamSettings.tlsSettings = {
            serverName: sni,
            allowInsecure: true,
            fingerprint: fingerprint,
            alpn: ["h2", "http/1.1"]
        };
    } else if (effectiveSecurity === 'reality') {
        streamSettings.realitySettings = {
            serverName: sni,
            fingerprint: fingerprint,
            publicKey: serverInfo.publicKey || "",
            shortId: serverInfo.shortId || "",
            spiderX: "/"
        };
    }

    if (network === 'ws') {
        streamSettings.wsSettings = {
            path: wsPath,
            headers: {
                Host: sni
            }
        };
    } else if (network === 'grpc') {
        streamSettings.grpcSettings = {
            serviceName: wsPath.replace(/^\//, '') || 'grpc',
            multiMode: true
        };
    } else if (network === 'tcp') {
        streamSettings.tcpSettings = {
            header: {
                type: "none"
            }
        };
    }

    const outbound = {
        tag: "proxy",
        protocol: protocol,
        settings: outboundSettings,
        streamSettings: streamSettings,
        mux: {
            enabled: false,
            concurrency: -1
        }
    };

    // بناء ملف JSON الكامل (Inbounds + DNS + Outbounds + Routing Rules لحجب الاتصال وتوجيه اللعبة)
    return {
        remarks: meta.tag,
        log: {
            loglevel: "warning"
        },
        dns: {
            servers: meta.dns,
            queryStrategy: "UseIPv4"
        },
        inbounds: [
            {
                tag: "socks-in",
                port: 10808,
                listen: "127.0.0.1",
                protocol: "socks",
                sniffing: {
                    enabled: true,
                    destOverride: ["http", "tls", "quic"]
                },
                settings: {
                    auth: "noauth",
                    udp: true
                }
            },
            {
                tag: "http-in",
                port: 10809,
                listen: "127.0.0.1",
                protocol: "http",
                settings: {
                    allowTransparent: false
                }
            }
        ],
        outbounds: [
            outbound,
            {
                tag: "direct",
                protocol: "freedom",
                settings: {
                    domainStrategy: "UseIPv4"
                }
            },
            {
                tag: "block",
                protocol: "blackhole",
                settings: {
                    response: {
                        type: "http"
                    }
                }
            }
        ],
        routing: {
            domainStrategy: meta.strategy,
            domainMatcher: meta.domainMatcher,
            rules: [
                {
                    type: "field",
                    ip: ["geoip:private"],
                    outboundTag: "direct"
                },
                {
                    type: "field",
                    domain: meta.blockDomains,
                    outboundTag: "block"
                },
                {
                    type: "field",
                    network: "udp",
                    port: meta.blockUdpPorts,
                    outboundTag: "block"
                },
                {
                    type: "field",
                    network: "tcp",
                    port: meta.blockTcpPorts,
                    outboundTag: "block"
                },
                {
                    type: "field",
                    network: "tcp,udp",
                    port: meta.proxyPorts,
                    outboundTag: "proxy"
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
            link: "",
            links: {},
            serverConfig: {
                host: "",
                port: "443",
                username: "",
                password: "",
                uuid: "",
                sni: "",
                path: "/",
                protocol: "vless",
                network: "ws",
                security: "tls",
                fp: "chrome",
                updateOnOpen: true,
                directLink: true
            },
            featureJson: {}
        };
    }
    if (!data.links || typeof data.links !== 'object') data.links = {};
    if (!data.serverConfig || typeof data.serverConfig !== 'object') {
        data.serverConfig = {
            host: "",
            port: "443",
            username: "",
            password: "",
            uuid: "",
            sni: "",
            path: "/",
            protocol: "vless",
            network: "ws",
            security: "tls",
            fp: "chrome",
            updateOnOpen: true,
            directLink: true
        };
    }
    if (!data.serverConfig.password && data.serverConfig.uuid) {
        data.serverConfig.password = data.serverConfig.uuid;
    }
    if (!data.serverConfig.security) data.serverConfig.security = "tls";
    if (!data.serverConfig.fp) data.serverConfig.fp = "chrome";
    if (typeof data.serverConfig.updateOnOpen !== 'boolean') data.serverConfig.updateOnOpen = true;
    if (typeof data.serverConfig.directLink !== 'boolean') data.serverConfig.directLink = true;

    if (!data.featureJson || typeof data.featureJson !== 'object') data.featureJson = {};
    if (typeof data.link !== 'string') {
        data.link = data.links.master || Object.values(data.links).find(v => typeof v === 'string' && v.trim()) || "";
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

// 2. مسار تقديم ملف JSON الكامل لتطبيق Happ مع دعم Update on Open وترويسات التحديث الفوري
app.get('/api/sub/:feature', (req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');

    const feature = String(req.params.feature || 'master').trim();
    const keyCode = String(req.query.key || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();

    if (keyCode) {
        const rec = db.keys[keyCode];
        if (!rec || (rec.expiresAt && Date.now() >= rec.expiresAt)) {
            return res.status(403).json({ error: "اشتراك غير صالح أو منتهي" });
        }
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
    res.setHeader('Profile-Update-Interval', '1');
    res.setHeader('Subscription-Auto-Update', updateOnOpen ? '1' : '0');
    res.setHeader('Update-On-Open', updateOnOpen ? 'true' : 'false');
    res.setHeader('Subscription-Userinfo', 'upload=0; download=0; total=107374182400; expire=0');
    res.send(typeof jsonPayload === 'string' ? jsonPayload : JSON.stringify(jsonPayload, null, 2));
});

// 3. مسار التحقق من المفتاح وإرجاع الرابط المباشر لكل ميزة (بدون إغلاق الإعدادات)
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
    const useDirect = !db.serverConfig || db.serverConfig.directLink !== false;

    // بناء خريطة الروابط المباشرة لكل ميزة
    const dynamicLinks = {};
    for (const feat of DEFAULT_FEATURES) {
        if (db.links && db.links[feat] && db.links[feat].trim() && !db.links[feat].includes('/api/sub/')) {
            dynamicLinks[feat] = useDirect ? ensureDirectHappUrl(db.links[feat].trim()) : db.links[feat].trim();
        } else if ((db.serverConfig && db.serverConfig.host) || db.featureJson[feat]) {
            const subUrl = `${baseUrl}/api/sub/${feat}?key=${rawCode}`;
            dynamicLinks[feat] = useDirect ? `happ://crypt5/${subUrl}` : subUrl;
        } else if (db.link) {
            dynamicLinks[feat] = useDirect ? ensureDirectHappUrl(db.link.trim()) : db.link.trim();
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
        left: left,
        total: record.durationMs,
        link: selectedLink,
        links: dynamicLinks,
        directLink: useDirect,
        updateOnOpen: !db.serverConfig || db.serverConfig.updateOnOpen !== false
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

// حفظ معلومات السيرفر وتوليد كود JSON الكامل + الروابط المباشرة لكل ميزة
app.post('/api/admin/links', requireAdmin, (req, res) => {
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    const baseUrl = `${proto}://${req.get('host')}`;

    if (req.body.serverConfig && typeof req.body.serverConfig === 'object') {
        const pwd = String(req.body.serverConfig.password || req.body.serverConfig.uuid || '').trim();
        const directLink = req.body.serverConfig.directLink !== false;
        const updateOnOpen = req.body.serverConfig.updateOnOpen !== false;

        db.serverConfig = {
            host: String(req.body.serverConfig.host || '').trim(),
            port: String(req.body.serverConfig.port || '443').trim(),
            username: String(req.body.serverConfig.username || '').trim(),
            password: pwd,
            uuid: pwd,
            sni: String(req.body.serverConfig.sni || '').trim(),
            path: String(req.body.serverConfig.path || '/').trim() || '/',
            protocol: String(req.body.serverConfig.protocol || 'vless').trim(),
            network: String(req.body.serverConfig.network || 'ws').trim(),
            security: String(req.body.serverConfig.security || 'tls').trim(),
            fp: String(req.body.serverConfig.fp || 'chrome').trim(),
            updateOnOpen: updateOnOpen,
            directLink: directLink
        };

        if (db.serverConfig.host) {
            for (const feat of DEFAULT_FEATURES) {
                db.featureJson[feat] = buildHappJsonConfig(db.serverConfig, feat);
                const rawSub = `${baseUrl}/api/sub/${feat}`;
                db.links[feat] = directLink ? `happ://crypt5/${rawSub}` : rawSub;
            }
            db.link = db.links.aim_gloo;
        }
    }

    if (req.body.links && typeof req.body.links === 'object') {
        const directLink = !db.serverConfig || db.serverConfig.directLink !== false;
        for (const [k, v] of Object.entries(req.body.links)) {
            if (typeof v === 'string' && v.trim()) {
                db.links[k] = directLink ? ensureDirectHappUrl(v.trim()) : v.trim();
            }
        }
    }

    if (typeof req.body.link === 'string' && req.body.link.trim()) {
        const directLink = !db.serverConfig || db.serverConfig.directLink !== false;
        db.link = directLink ? ensureDirectHappUrl(req.body.link.trim()) : req.body.link.trim();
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
