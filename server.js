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

/* قاعدة كود JSON الخاصة بـ CR7 (قابلة للتعديل لكل ميزة من لوحة الأدمن) */
const CR7_HAPP_CONFIG = {
  "dns": {
    "tag": "dns-query",
    "hosts": {
      "gstatic.com": "172.217.16.131",
      "lkfl2.nalog.ru": "213.24.64.175",
      "lknpd.nalog.ru": "213.24.64.181",
      "www.gstatic.com": "172.217.16.131",
      "cp.cloudflare.com": "104.16.132.229",
      "remn2.telegavpn.org": "45.139.26.204",
      "connectivitycheck.gstatic.com": "172.217.16.131"
    },
    "servers": [
      {
        "address": "77.88.8.8",
        "domains": [
          "geosite:private",
          "geosite:category-ru",
          "geosite:whitelist",
          "geosite:microsoft",
          "geosite:apple",
          "geosite:epicgames",
          "geosite:origin",
          "geosite:riot",
          "geosite:escapefromtarkov",
          "geosite:steam",
          "geosite:twitch",
          "geosite:pinterest",
          "geosite:faceit",
          "domain:ru",
          "domain:xn--p1ai",
          "yastatic.net",
          "yandexcloud.net",
          "naydex.net",
          "yndx.net",
          "yandex.net",
          "yantp.net",
          "static-storage.net",
          "yandex-images.clstorage.net",
          "smartcaptcha.yandexcloud.net",
          "wildberries.com",
          "wbstatic.net",
          "wbwh.tech",
          "paywb.com",
          "motiv.me",
          "vk.com",
          "vk.me",
          "vk.cc",
          "userapi.com",
          "vkuseraudio.net",
          "vk-portal.net",
          "vkuser.net",
          "vk-cdn.net",
          "cdn-vk.net",
          "netmonet.co",
          "whoosh.bike",
          "kaspersky.com",
          "ds.kaspersky.com",
          "ksn-ca-geo.kaspersky-labs.com",
          "ksn-ml-geo.kaspersky-labs.com",
          "ksn-cinfo-geo.kaspersky-labs.com",
          "domain:wylsa.com",
          "domain:t-bank-app.su",
          "domain:web-cabinet-online.com",
          "domain:cabinet-web-service.com",
          "domain:web-cabinet-service.com",
          "domain:online-service-account.com",
          "domain:service-account-online.com",
          "domain:t-static-online.com",
          "domain:t.finance",
          "domain:tinkoff-group.com",
          "domain:tinkoff.ai",
          "domain:t-tech.dev",
          "domain:koshelek.app",
          "domain:sberbank.com",
          "domain:sber.me",
          "domain:spasibo.digital",
          "domain:spasibo.market",
          "domain:wibes.com",
          "domain:mp.world",
          "domain:xn--90ab.com",
          "domain:ozon.com",
          "domain:ozon.by",
          "domain:ozon.travel",
          "domain:ozon.tech",
          "domain:ozon.dev",
          "domain:ozon.express",
          "domain:tvoyodbo.online",
          "domain:mts.investments",
          "domain:alfaonline.org",
          "domain:alfabank.st",
          "domain:alfa.me",
          "domain:alfa-bank.info",
          "domain:ametrica.org",
          "domain:pushserver.edna.id",
          "domain:f6.security",
          "domain:dion.vc",
          "domain:t1.cloud",
          "domain:inplat-tech.com",
          "domain:servicepipe.tech",
          "domain:ok.me",
          "domain:ok.games",
          "domain:rutube.sport",
          "domain:avito.com",
          "domain:ya.cc",
          "domain:yadi.sk",
          "domain:moosic.io",
          "domain:vkontakte.com",
          "domain:vk.kz",
          "domain:vkclips.app",
          "domain:vkuserlive.com",
          "domain:vkplay.com",
          "domain:vkplay.live",
          "domain:vkpay.io",
          "domain:vkpay.com",
          "domain:vkpay.app",
          "domain:payservice.io",
          "domain:odnoklassniki.by",
          "domain:odnoklassniki.am",
          "domain:odnoklassniki.eu",
          "domain:odnoklassniki.lv",
          "domain:odnoklassniki.tj",
          "domain:odnoklassniki.co.ee",
          "domain:odnoklasniki.by",
          "domain:odnoklasniki.ua",
          "domain:my.com",
          "domain:mytopf.com",
          "domain:mytrk.link",
          "domain:smailru.net",
          "domain:vmailru.net",
          "domain:staticmy.com",
          "domain:attachmy.com",
          "domain:datacloudmy.com",
          "domain:mpgw-my.com",
          "domain:vkcs.cloud",
          "domain:bizmrg.com",
          "domain:mcs.st",
          "domain:tarantool.io",
          "domain:vkcloud.kz",
          "domain:vkcloud-static.kz",
          "domain:vkworkspace.kz",
          "domain:armgs.team",
          "domain:cups.online",
          "domain:yclients.com",
          "domain:movika.com",
          "domain:viqeo.tv",
          "domain:skillbox.pro",
          "domain:skbx.pro",
          "domain:playkey.net",
          "domain:mrgcdn.net",
          "domain:astrum.top",
          "domain:gmru.net",
          "domain:ru.warface.com",
          "domain:su",
          "domain:by",
          "domain:ookcdn.ru",
          "domain:yabenzin.app",
          "domain:telecomnetwork.me"
        ],
        "expectIPs": [
          "geoip:!private"
        ],
        "skipFallback": false
      },
      {
        "address": "https://8.8.8.8/dns-query",
        "skipFallback": false
      },
      {
        "address": "https://1.1.1.1/dns-query",
        "skipFallback": false
      }
    ],
    "serveStale": true,
    "disableCache": false,
    "queryStrategy": "UseIPv4",
    "disableFallbackIfMatch": false
  },
  "log": {
    "loglevel": "warning"
  },
  "stats": {},
  "policy": {
    "levels": {
      "0": {
        "connIdle": 120,
        "handshake": 4,
        "uplinkOnly": 1,
        "downlinkOnly": 1
      },
      "8": {
        "connIdle": 120,
        "handshake": 4,
        "uplinkOnly": 1,
        "downlinkOnly": 1
      }
    },
    "system": {
      "statsOutboundUplink": true,
      "statsOutboundDownlink": true
    }
  },
  "routing": {
    "rules": [
      {
        "type": "field",
        "inboundTag": [
          "primary-balancer-random-in"
        ],
        "balancerTag": "Primary_Balancer_Random"
      },
      {
        "type": "field",
        "inboundTag": [
          "chained-in"
        ],
        "balancerTag": "Chained_Balancer"
      },
      {
        "type": "field",
        "inboundTag": [
          "emergency-in"
        ],
        "balancerTag": "Emergency_Balancer"
      },
      {
        "type": "field",
        "inboundTag": [
          "emergency-balancer-random-in"
        ],
        "balancerTag": "Emergency_Balancer_Random"
      },
      {
        "ip": [
          "77.88.8.8",
          "77.88.8.1"
        ],
        "type": "field",
        "inboundTag": [
          "dns-query"
        ],
        "outboundTag": "direct"
      },
      {
        "ip": [
          "8.8.8.8",
          "1.1.1.1"
        ],
        "type": "field",
        "inboundTag": [
          "dns-query"
        ],
        "balancerTag": "Primary_Balancer"
      },
      {
        "port": 53,
        "outboundTag": "dns-out"
      },
      {
        "ip": [
          "77.88.8.8",
          "77.88.8.1"
        ],
        "type": "field",
        "outboundTag": "direct"
      },
      {
        "ip": [
          "8.8.8.8",
          "1.1.1.1"
        ],
        "type": "field",
        "balancerTag": "Primary_Balancer"
      },
      {
        "ip": [
          "172.217.16.131",
          "104.16.132.229"
        ],
        "type": "field",
        "domain": [
          "www.gstatic.com",
          "gstatic.com",
          "connectivitycheck.gstatic.com",
          "cp.cloudflare.com"
        ],
        "balancerTag": "Primary_Balancer"
      },
      {
        "domain": [
          "geosite:win-spy",
          "geosite:torrent",
          "geosite:category-ads",
          "domain:an.yandex.ru",
          "domain:an.yandex.com",
          "domain:mobileads.yandex.ru",
          "domain:adfox.yandex.ru",
          "domain:adfox.ru",
          "domain:ads.yandex.ru",
          "domain:ads.yandex.com",
          "domain:bs.yandex.ru",
          "domain:bs.yandex.com",
          "domain:yandexadexchange.net",
          "domain:appmetrica.yandex.ru",
          "domain:appmetrica.yandex.net",
          "domain:appmetrica.yandex.com",
          "domain:pagead2.googlesyndication.com",
          "domain:googleads.g.doubleclick.net",
          "domain:adservice.google.com"
        ],
        "outboundTag": "block"
      },
      {
        "port": "443",
        "type": "field",
        "domain": [
          "geosite:google-play",
          "geosite:github",
          "geosite:twitch-ads",
          "geosite:youtube",
          "geosite:telegram",
          "clients6.google.com",
          "gemini.google.com",
          "s.youtube.com",
          "www.artstation.com",
          "geosite:google-deepmind",
          "forums.plutonium.pw",
          "flow.google.com",
          "aistudio.google.com",
          "generativelanguage.googleapis.com",
          "alkalimakersuite-pa.clients6.google.com",
          "domain:telegavpn.org",
          "remn2.telegavpn.org",
          "domain:openai.com",
          "domain:chatgpt.com",
          "domain:claude.ai",
          "domain:anthropic.com"
        ],
        "network": "udp",
        "outboundTag": "block"
      },
      {
        "domain": [
          "geosite:google-play",
          "geosite:github",
          "geosite:twitch-ads",
          "geosite:youtube",
          "geosite:telegram",
          "clients6.google.com",
          "gemini.google.com",
          "s.youtube.com",
          "www.artstation.com",
          "geosite:google-deepmind",
          "forums.plutonium.pw",
          "flow.google.com",
          "aistudio.google.com",
          "generativelanguage.googleapis.com",
          "alkalimakersuite-pa.clients6.google.com",
          "domain:telegavpn.org",
          "remn2.telegavpn.org",
          "domain:openai.com",
          "domain:chatgpt.com",
          "domain:claude.ai",
          "domain:anthropic.com"
        ],
        "balancerTag": "Primary_Balancer"
      },
      {
        "domain": [
          "geosite:private",
          "geosite:category-ru",
          "geosite:whitelist",
          "geosite:microsoft",
          "geosite:apple",
          "geosite:epicgames",
          "geosite:origin",
          "geosite:riot",
          "geosite:escapefromtarkov",
          "geosite:steam",
          "geosite:twitch",
          "geosite:pinterest",
          "geosite:faceit",
          "domain:ru",
          "domain:xn--p1ai",
          "yastatic.net",
          "yandexcloud.net",
          "naydex.net",
          "yndx.net",
          "yandex.net",
          "yantp.net",
          "static-storage.net",
          "yandex-images.clstorage.net",
          "smartcaptcha.yandexcloud.net",
          "wildberries.com",
          "wbstatic.net",
          "wbwh.tech",
          "paywb.com",
          "motiv.me",
          "vk.com",
          "vk.me",
          "vk.cc",
          "userapi.com",
          "vkuseraudio.net",
          "vk-portal.net",
          "vkuser.net",
          "vk-cdn.net",
          "cdn-vk.net",
          "netmonet.co",
          "whoosh.bike",
          "kaspersky.com",
          "ds.kaspersky.com",
          "ksn-ca-geo.kaspersky-labs.com",
          "ksn-ml-geo.kaspersky-labs.com",
          "ksn-cinfo-geo.kaspersky-labs.com",
          "domain:wylsa.com",
          "domain:t-bank-app.su",
          "domain:web-cabinet-online.com",
          "domain:cabinet-web-service.com",
          "domain:web-cabinet-service.com",
          "domain:online-service-account.com",
          "domain:service-account-online.com",
          "domain:t-static-online.com",
          "domain:t.finance",
          "domain:tinkoff-group.com",
          "domain:tinkoff.ai",
          "domain:t-tech.dev",
          "domain:koshelek.app",
          "domain:sberbank.com",
          "domain:sber.me",
          "domain:spasibo.digital",
          "domain:spasibo.market",
          "domain:wibes.com",
          "domain:mp.world",
          "domain:xn--90ab.com",
          "domain:ozon.com",
          "domain:ozon.by",
          "domain:ozon.travel",
          "domain:ozon.tech",
          "domain:ozon.dev",
          "domain:ozon.express",
          "domain:tvoyodbo.online",
          "domain:mts.investments",
          "domain:alfaonline.org",
          "domain:alfabank.st",
          "domain:alfa.me",
          "domain:alfa-bank.info",
          "domain:ametrica.org",
          "domain:pushserver.edna.id",
          "domain:f6.security",
          "domain:dion.vc",
          "domain:t1.cloud",
          "domain:inplat-tech.com",
          "domain:servicepipe.tech",
          "domain:ok.me",
          "domain:ok.games",
          "domain:rutube.sport",
          "domain:avito.com",
          "domain:ya.cc",
          "domain:yadi.sk",
          "domain:moosic.io",
          "domain:vkontakte.com",
          "domain:vk.kz",
          "domain:vkclips.app",
          "domain:vkuserlive.com",
          "domain:vkplay.com",
          "domain:vkplay.live",
          "domain:vkpay.io",
          "domain:vkpay.com",
          "domain:vkpay.app",
          "domain:payservice.io",
          "domain:odnoklassniki.by",
          "domain:odnoklassniki.am",
          "domain:odnoklassniki.eu",
          "domain:odnoklassniki.lv",
          "domain:odnoklassniki.tj",
          "domain:odnoklassniki.co.ee",
          "domain:odnoklasniki.by",
          "domain:odnoklasniki.ua",
          "domain:my.com",
          "domain:mytopf.com",
          "domain:mytrk.link",
          "domain:smailru.net",
          "domain:vmailru.net",
          "domain:staticmy.com",
          "domain:attachmy.com",
          "domain:datacloudmy.com",
          "domain:mpgw-my.com",
          "domain:vkcs.cloud",
          "domain:bizmrg.com",
          "domain:mcs.st",
          "domain:tarantool.io",
          "domain:vkcloud.kz",
          "domain:vkcloud-static.kz",
          "domain:vkworkspace.kz",
          "domain:armgs.team",
          "domain:cups.online",
          "domain:yclients.com",
          "domain:movika.com",
          "domain:viqeo.tv",
          "domain:skillbox.pro",
          "domain:skbx.pro",
          "domain:playkey.net",
          "domain:mrgcdn.net",
          "domain:astrum.top",
          "domain:gmru.net",
          "domain:ru.warface.com",
          "domain:su",
          "domain:by",
          "domain:ookcdn.ru",
          "domain:yabenzin.app",
          "domain:telecomnetwork.me"
        ],
        "outboundTag": "direct"
      },
      {
        "ip": [
          "45.139.26.204"
        ],
        "type": "field",
        "balancerTag": "Primary_Balancer"
      },
      {
        "ip": [
          "geoip:private",
          "geoip:direct"
        ],
        "outboundTag": "direct"
      },
      {
        "port": "443",
        "type": "field",
        "network": "udp",
        "outboundTag": "block"
      },
      {
        "type": "field",
        "network": "tcp,udp",
        "balancerTag": "Primary_Balancer"
      }
    ],
    "balancers": [
      {
        "tag": "Primary_Balancer",
        "selector": [
          "proxy",
          "chain-node"
        ],
        "strategy": {
          "type": "leastPing"
        },
        "fallbackTag": "fallback-emergency-loop"
      },
      {
        "tag": "Primary_Balancer_Random",
        "selector": [
          "proxy",
          "chain-node"
        ],
        "strategy": {
          "type": "random"
        },
        "fallbackTag": "fallback-emergency-loop"
      },
      {
        "tag": "Chained_Balancer",
        "selector": [
          "chain-node"
        ],
        "strategy": {
          "type": "leastPing"
        },
        "fallbackTag": "fallback-emergency-loop"
      },
      {
        "tag": "Emergency_Balancer",
        "selector": [
          "backup-node"
        ],
        "strategy": {
          "type": "leastPing"
        },
        "fallbackTag": "chain-node"
      },
      {
        "tag": "Emergency_Balancer_Random",
        "selector": [
          "backup-node"
        ],
        "strategy": {
          "type": "random"
        },
        "fallbackTag": "chain-node"
      }
    ],
    "domainStrategy": "IPIfNonMatch"
  },
  "inbounds": [
    {
      "tag": "socks",
      "port": 10808,
      "listen": "127.0.0.1",
      "protocol": "socks",
      "settings": {
        "udp": true,
        "auth": "noauth",
        "userLevel": 8
      },
      "sniffing": {
        "enabled": true,
        "routeOnly": true,
        "destOverride": [
          "http",
          "quic",
          "tls"
        ]
      }
    },
    {
      "tag": "http",
      "port": 10809,
      "listen": "127.0.0.1",
      "protocol": "http",
      "settings": {
        "userLevel": 8
      },
      "sniffing": {
        "enabled": true,
        "routeOnly": true,
        "destOverride": [
          "http",
          "quic",
          "tls"
        ]
      }
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "hysteria",
      "settings": {
        "address": "cdn10.yabenzin.app",
        "port": 8443,
        "version": 2
      },
      "streamSettings": {
        "network": "hysteria",
        "hysteriaSettings": {
          "version": 2,
          "auth": "7f762b0d-e6a6-40df-afbf-4b91b9f8f45e"
        },
        "security": "tls",
        "tlsSettings": {
          "serverName": "cdn10.yabenzin.app",
          "enableSessionResumption": false,
          "fingerprint": "firefox",
          "alpn": [
            "h3"
          ]
        },
        "sockopt": {
          "tcpMaxSeg": 1400,
          "tcpNoDelay": true,
          "tcpCongestion": "bbr",
          "tcpKeepAliveIdle": 60,
          "tcpKeepAliveInterval": 15
        },
        "finalmask": {
          "udp": [
            {
              "type": "salamander",
              "settings": {
                "password": "x9KvL2mP4nC72H3w"
              }
            }
          ],
          "quicParams": {
            "debug": false,
            "congestion": "bbr"
          }
        }
      },
      "mux": {
        "enabled": false,
        "concurrency": -1,
        "xudpConcurrency": 16,
        "xudpProxyUDP443": "reject"
      }
    },
    {
      "tag": "chain-node",
      "protocol": "vless",
      "settings": {
        "vnext": [
          {
            "address": "all.cdn.telecomnetwork.me",
            "port": 443,
            "users": [
              {
                "id": "7f762b0d-e6a6-40df-afbf-4b91b9f8f45e",
                "encryption": "none",
                "flow": ""
              }
            ]
          }
        ]
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "mode": "packet-up",
          "host": "all.cdn.telecomnetwork.me",
          "path": "/api/v2/world"
        },
        "security": "tls",
        "tlsSettings": {
          "serverName": "all.cdn.telecomnetwork.me",
          "enableSessionResumption": false,
          "fingerprint": "firefox",
          "alpn": [
            "h2"
          ]
        },
        "sockopt": {
          "tcpMptcp": false,
          "tcpMaxSeg": 1200,
          "tcpNoDelay": true,
          "tcpFastOpen": false,
          "tcpCongestion": "bbr",
          "tcpUserTimeout": 10000,
          "tcpKeepAliveIdle": 30,
          "tcpKeepAliveInterval": 15
        }
      },
      "mux": {
        "enabled": false,
        "concurrency": -1,
        "xudpConcurrency": 16,
        "xudpProxyUDP443": "reject"
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom"
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    },
    {
      "tag": "dns-out",
      "protocol": "dns"
    }
  ]
};

const FEATURE_PROFILES = {
    aim_gloo: {
        remarks: "CR7_AIM_GLOO_HAPP",
        label: "أيم بوت + ثلجة مقلوبة",
        dnsStrategy: "UseIPv4",
        domainStrategy: "IPIfNonMatch",
        priorityServers: ["1.1.1.1", "8.8.8.8"]
    },
    hs_medkit_revive: {
        remarks: "CR7_HS_MEDKIT_REVIVE_HAPP",
        label: "هيد شوت حلال + ميدكت سريع + ريفايف",
        dnsStrategy: "UseIPv4",
        domainStrategy: "IPIfNonMatch",
        priorityServers: ["8.8.8.8", "1.1.1.1"]
    },
    aim_climb: {
        remarks: "CR7_AIM_CLIMB_HAPP",
        label: "أيم بوت + تسلّق الدروب الحلال",
        dnsStrategy: "UseIPv4",
        domainStrategy: "IPIfNonMatch",
        priorityServers: ["1.0.0.1", "1.1.1.1"]
    },
    neck_medkit_revive: {
        remarks: "CR7_NECK_MEDKIT_REVIVE_HAPP",
        label: "أيم نك + ميدكت سريع + ريفايف",
        dnsStrategy: "UseIPv4",
        domainStrategy: "IPIfNonMatch",
        priorityServers: ["9.9.9.9", "1.1.1.1"]
    }
};

function cloneJson(obj) {
    return JSON.parse(JSON.stringify(obj));
}

/* بناء كود JSON للميزة: يستخدم التعديل المخصص إن وُجد، وإلا يبني من CR7_HAPP_CONFIG وبيانات السيرفر */
function buildHappJsonConfig(serverInfo, featureKey, customJsonMap) {
    const feat = String(featureKey || 'aim_gloo').trim();
    if (customJsonMap && customJsonMap[feat]) {
        const customObj = (typeof customJsonMap[feat] === 'string')
            ? JSON.parse(customJsonMap[feat])
            : cloneJson(customJsonMap[feat]);
        if (!customObj.remarks) {
            customObj.remarks = (FEATURE_PROFILES[feat] && FEATURE_PROFILES[feat].remarks) || `CR7_${feat.toUpperCase()}_HAPP`;
        }
        return customObj;
    }

    const cfg = cloneJson(CR7_HAPP_CONFIG);
    const prof = FEATURE_PROFILES[feat] || {
        remarks: `CR7_${feat.toUpperCase()}_HAPP`,
        label: feat.toUpperCase(),
        dnsStrategy: "UseIPv4",
        domainStrategy: "IPIfNonMatch",
        priorityServers: ["1.1.1.1", "8.8.8.8"]
    };

    cfg.remarks = prof.remarks;
    cfg.cr7Feature = feat;
    cfg.cr7FeatureName = prof.label;

    if (cfg.dns) {
        cfg.dns.queryStrategy = prof.dnsStrategy || "UseIPv4";
        if (Array.isArray(cfg.dns.servers)) {
            const primaryDns = prof.priorityServers[0] || "1.1.1.1";
            cfg.dns.servers.unshift({
                address: primaryDns,
                port: 53,
                skipFallback: false
            });
        }
    }

    if (cfg.routing) {
        cfg.routing.domainStrategy = prof.domainStrategy || "IPIfNonMatch";
    }

    if (serverInfo && Array.isArray(cfg.outbounds)) {
        const host = String(serverInfo.host || '').trim();
        const port = parseInt(serverInfo.port, 10);
        const sni = String(serverInfo.sni || host || '').trim();
        const auth = String(serverInfo.auth || '').trim();
        const uuid = String(serverInfo.uuid || serverInfo.password || '').trim();

        for (const ob of cfg.outbounds) {
            if (ob && ob.tag === 'proxy' && ob.protocol === 'hysteria') {
                if (host && ob.settings) ob.settings.address = host;
                if (port > 0 && ob.settings) ob.settings.port = port;
                if (sni && ob.streamSettings && ob.streamSettings.tlsSettings) {
                    ob.streamSettings.tlsSettings.serverName = sni;
                }
                if (auth && ob.streamSettings && ob.streamSettings.hysteriaSettings) {
                    ob.streamSettings.hysteriaSettings.auth = auth;
                }
            }
            if (ob && ob.tag === 'chain-node' && ob.protocol === 'vless' && uuid) {
                if (ob.settings && Array.isArray(ob.settings.vnext)) {
                    for (const vn of ob.settings.vnext) {
                        if (Array.isArray(vn.users)) {
                            for (const u of vn.users) {
                                u.id = uuid;
                            }
                        }
                    }
                }
            }
        }
    }

    return cfg;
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
    if (!data.customFeatureJson || typeof data.customFeatureJson !== 'object' || Array.isArray(data.customFeatureJson)) data.customFeatureJson = {};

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
for (const feat of DEFAULT_FEATURES) {
    if (!db.featureJson[feat] || db.customFeatureJson[feat]) {
        db.featureJson[feat] = buildHappJsonConfig(db.serverConfig, feat, db.customFeatureJson);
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
    if (db.customFeatureJson && db.customFeatureJson[feature]) {
        jsonPayload = buildHappJsonConfig(db.serverConfig, feature, db.customFeatureJson);
    } else if (db.featureJson[feature]) {
        jsonPayload = db.featureJson[feature];
    } else {
        jsonPayload = buildHappJsonConfig(db.serverConfig, feature, db.customFeatureJson);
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
        const subUrl = `${baseUrl}/api/sub/${feat}?key=${rawCode}`;
        dynamicLinks[feat] = useDirect ? `happ://add/${subUrl}` : subUrl;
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

        for (const feat of DEFAULT_FEATURES) {
            db.featureJson[feat] = buildHappJsonConfig(db.serverConfig, feat, db.customFeatureJson);
            const rawSub = `${baseUrl}/api/sub/${feat}`;
            db.links[feat] = db.serverConfig.directLink ? `happ://add/${rawSub}` : rawSub;
        }
        db.link = db.links.aim_gloo || db.link;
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


app.post('/api/admin/feature-json', requireAdmin, (req, res) => {
    const feature = String((req.body && req.body.feature) || 'aim_gloo').trim();
    const rawJson = req.body && req.body.json;
    const resetDefault = !!(req.body && req.body.resetDefault);
    const baseUrl = baseUrlOf(req);
    const useDirect = !db.serverConfig || db.serverConfig.directLink !== false;

    if (resetDefault) {
        delete db.customFeatureJson[feature];
        db.featureJson[feature] = buildHappJsonConfig(db.serverConfig, feature, db.customFeatureJson);
    } else {
        let parsedObj = null;
        try {
            parsedObj = (typeof rawJson === 'string') ? JSON.parse(rawJson) : rawJson;
        } catch (err) {
            return res.json({ success: false, error: "صيغة JSON غير صحيحة: " + err.message });
        }
        if (!parsedObj || typeof parsedObj !== 'object' || Array.isArray(parsedObj)) {
            return res.json({ success: false, error: "يجب أن يكون كود JSON كائناً صالحاً." });
        }
        db.customFeatureJson[feature] = parsedObj;
        db.featureJson[feature] = buildHappJsonConfig(db.serverConfig, feature, db.customFeatureJson);
    }

    const rawSub = `${baseUrl}/api/sub/${encodeURIComponent(feature)}`;
    db.links[feature] = useDirect ? `happ://add/${rawSub}` : rawSub;
    saveDB(db);

    res.json({
        success: true,
        feature,
        featureJson: db.featureJson,
        customFeatureJson: db.customFeatureJson,
        links: db.links
    });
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
