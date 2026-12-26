// ==UserScript==
// @name         Domain Sniffer Pro — сбор доменов + детектор блокировок (РФ)
// @namespace    http://tampermonkey.net/
// @version      4.19
// @description  Сбор доменов/поддоменов + блокировки (реестр, DPI, IP, ~16-20КБ) + маршрут (прокси/напрямую, Clash API) + региональная проверка по РФ через cheburcheck.ru (SNI/ТСПУ/DNS/CDN-блок по регионам)
// @match        *://*/*
// @run-at       document-start
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_deleteValue
// @grant        GM_listValues
// @grant        GM_setClipboard
// @grant        unsafeWindow
// @connect      cheburcheck.ru
// @connect      antifilter.download
// @connect      dns.google
// @connect      cloudflare-dns.com
// @connect      www.cloudflare.com
// @connect      api.sypexgeo.net
// @connect      ip-api.com
// @connect      127.0.0.1
// @connect      localhost
// @connect      *
// @homepageURL  https://github.com/Kakuzaaa/sniff
// @supportURL   https://github.com/Kakuzaaa/sniff/issues
// @updateURL    https://cdn.jsdelivr.net/gh/Kakuzaaa/sniff@main/domain-sniffer-pro.user.js
// @downloadURL  https://cdn.jsdelivr.net/gh/Kakuzaaa/sniff@main/domain-sniffer-pro.user.js
// ==/UserScript==

/*
  ═══════════════════════════════════════════════════════════════════════
  СБОР ДОМЕНОВ (с 0-й мс):
   • перехват fetch / XHR / WebSocket / EventSource(SSE) / sendBeacon /
     RTCPeerConnection (STUN/TURN) — через unsafeWindow, чтобы видеть
     запросы самого сайта;
   • PerformanceObserver (все реальные загрузки, включая неудачные);
   • скан DOM: src/href/data-src/poster/action/formaction/srcset/style,
     содержимое <style> и доступных CSS-листов (url()/@import);
   • в iframe скрипт работает без UI и пересылает найденные домены
     в верхний фрейм через postMessage — так ловятся домены встроенных
     сторонних виджетов (плееры, капча и т.п.).

  ПРОВЕРКА БЛОКИРОВОК (кнопка «Проверить», нужен Tampermonkey/Violentmonkey):
   1. Реестр: списки-зеркала antifilter.download (domains.lst + subnet.lst
      + ip.lst), кэш на 12 ч в GM-хранилище. Проверяем и домен, и его IP
      (IP резолвим через DNS-over-HTTPS — так видны блоки хостингов
      типа Hetzner/Cloudflare по подсетям).
   2. Живые пробы GM_xmlhttpRequest к самому домену (без cookie), бейдж
      статуса = цветная точка + короткая подпись:
      • сброс соединения сразу        → ● DPI — похоже на DPI (по SNI);
      • HTTPS сброс, а HTTP отвечает  → ● DPI — почти наверняка DPI по SNI;
      • нет ответа (таймаут)          → ● IP — полная блокировка по IP;
      • обрыв после ~12–64КБ          → ● 16-20КБ — «частичная» блокировка;
      • устойчивая скорость < 16КБ/с  → ● медленно — замедление. Меряем
        ПОСЛЕ первых 16КБ (TTFB/«сервер думает» не учитывается) и только
        если получено ≥48КБ; таймаут с данными = «очень медленно» или
        «встало после NКБ», а НЕ «полная блокировка»;
      • успешный ответ                → ● OK — доступен.
   Способ блокировки в реестре не публикуется, поэтому тип определяется
   по фактическому поведению сети У ВАШЕГО провайдера — это эвристика.

  МАРШРУТ КАЖДОГО ДОМЕНА (через прокси или напрямую):
   • Если на роутере (Podkop / Forkop / NetShift) или локально на ПК
     (sing-box / clash / v2rayN с clash-api) включён Clash API
     (external_controller, обычно порт 9090 — в Podkop это «YACD /
     дашборд»), скрипт читает /connections и показывает для каждого
     домена: «через прокси» (с какой цепочкой) или «напрямую» и
     по какому правилу. Проба из «Чека» сама создаёт соединение,
     поэтому маршрут определяется и для доменов, которые сайт не грузит.
   • Без Clash API — только косвенно: сравниваем IP, который видят
     зарубежный и RU-сервис (детект сплит-маршрутизации и VPN-выхода).
     Поточечный маршрут в этом случае узнать нельзя.
   • красный бейдж «не в прокси» — домен блокируется, но в
     прокси-лист роутера не попал: вот почему сайт не работает.
   • БЕЗ Clash API — два косвенных признака (метки со знаком «?»):
     1) реестр + проба: домен в реестре, но доступен → скорее идёт
        через прокси; в реестре и блокируется → скорее напрямую;
     2) RU-хостинг + задержка: <60мс — как локально (напрямую),
        >90мс — как из-за границы (через зарубежный выход VPN).
        Гео IP берётся у ip-api.com, задержка — из живой пробы.
     CDN и европейские цели так не различить (RTT совпадает).

  РЕГИОНАЛЬНАЯ ПРОВЕРКА (кнопка «Регионы» или иконка глобуса на строке):
   • открытый API cheburcheck.ru: статика /api/v1/check (реестр +
     списки CDN-хостеров: Hetzner, Cloudflare и др.) и живой SSE-скан
     /api/v1/probe — десятки сканеров в регионах РФ присылают вердикты:
     SNI-блок (DPI), ТСПУ-блок (IP), подмена DNS, CDN-блок (16-20КБ),
     в белом списке, доступен.
   • даёт картину ПО ВСЕМ операторам, а не только у вашего провайдера:
     «SNI-блок 28/35 рег.» — домен режут почти везде.
   • кэш 6 ч на домен; сканы идут по одному — сервис бесплатный,
     комьюнити-сканеры не нагружаем параллельными запросами.
  ═══════════════════════════════════════════════════════════════════════
*/

(() => {
  'use strict';

  // ────────────────────────────── КОНФИГ ──────────────────────────────
  const CFG = {
    lists: {
      domains: 'https://antifilter.download/list/domains.lst', // домены из реестра
      subnet:  'https://antifilter.download/list/subnet.lst',  // подсети (CIDR)
      ip:      'https://antifilter.download/list/ip.lst',      // одиночные IP
    },
    listTtlMs: 12 * 60 * 60 * 1000, // обновление списков раз в 12 ч
    doh: ['https://dns.google/resolve', 'https://cloudflare-dns.com/dns-query'],
    probeTimeoutMs: 8000,
    probeConcurrency: 6,
    probeMaxBody: 256 * 1024,   // получили столько байт → домен живой, пробу прерываем
    partialMin: 12 * 1024,      // «частичная» блокировка: обрыв тела в диапазоне…
    partialMax: 64 * 1024,      // …12–64КБ (типичный случай — 16–20КБ)
    slowBytesPerSec: 16 * 1024, // устойчивая скорость ниже → «медленно» (замедление)
    slowSkipBytes: 16 * 1024,   // первые 16КБ не меряем (TTFB, «сервер думает»)
    slowMinBytes: 48 * 1024,    // меньше этого объёма скорость не измеряем вообще
    stallSilentMs: 2500,        // данные пришли и замолчали надолго → «встало», не «медленно»
    route: {
      // Clash API (sing-box): локальный ПК + типичные адреса OpenWrt-роутеров
      candidates: ['http://127.0.0.1:9090', 'http://192.168.1.1:9090', 'http://192.168.8.1:9090', 'http://192.168.31.1:9090', 'http://192.168.0.1:9090'],
      pollMs: 4000,        // период опроса /connections
      probeDelayMs: 1200,  // пауза после пробы, чтобы соединение появилось в /connections
    },
    echo: {
      foreign: 'https://www.cloudflare.com/cdn-cgi/trace', // какой IP/страну видит зарубежный сервис
      ru: 'https://api.sypexgeo.net/json/',                // какой IP видит RU-сервис (детект сплита)
    },
    geoBatchUrl: 'http://ip-api.com/batch', // гео IP-адресов (бесплатно, без ключа, батч до 100)
    ruDirectMs: 60, // RU-цель отвечает быстрее → похоже напрямую
    ruFarMs: 90,    // RU-цель отвечает дольше → похоже через зарубежный выход
    chb: {
      base: 'https://cheburcheck.ru', // открытый API региональных проверок
      probeTtlMs: 6 * 60 * 60 * 1000, // кэш живого скана на домен
      staticTtlMs: 24 * 60 * 60 * 1000, // кэш статики (реестр/CDN/гео)
      probeTimeoutMs: 180000,         // SSE-скан идёт ~60-90с
      firstByteMs: 60000,             // молчание до первого байта
      idleMs: 30000,                  // тишина после начала потока
      maxProbes: 200,                 // предохранитель от разросшегося SSE
    },
    sanity: { hosts: ['ya.ru', 'vk.com', 'gosuslugi.ru'], ttl: 10 * 60 * 1000 }, // контрольные точки достоверности (работают отовсюду)
    post16TimeoutMs: 10000, // POST 64КБ: таймаут = TSPU обрезает исходящий поток
    echoTtlMs: 10 * 60 * 1000, // кэш внешнего IP/сплита (запрос только по действию пользователя)
    limits: {
      maxHosts: 5000, maxStr: 400, queue: 5000, geo: 1500, routeIdx: 5000,
      chbQueue: 30, chbCache: 200, saveHosts: 5000,
    },
    tspu: { timeoutMs: 10000, hosts: [ // тестовые хосты на подсетях крупных провайдеров (из suite.json hyperion-cs)
      { p: 'Cloudflare', h: 'img.wzstats.gg' },
      { p: 'DigitalOcean', h: 'carishealthcare.com' },
      { p: 'Fastly', h: 'ssl.p.jwpcdn.com' },
      { p: 'AWS', h: 'www.getscope.com' },
      { p: 'Contabo', h: 'www.cateringexner.cz' },
    ] },
  };

  const SKEY = '__dsnf3_set';   // legacy-ключ sessionStorage (удаляем при старте)
  const SOPEN = '__dsnf3_open'; // открыта ли панель (несекретное состояние UI)

  // ────────────────────────────── ОКРУЖЕНИЕ ──────────────────────────────
  const isTop = (() => { try { return window.top === window.self; } catch { return false; } })();
  const uw = (() => { try { return typeof unsafeWindow !== 'undefined' ? unsafeWindow : window; } catch { return window; } })();
  const toPage = (fn) => { try { if (typeof exportFunction === 'function') return exportFunction(fn, uw); } catch {} return fn; };
  const hasGM = typeof GM_xmlhttpRequest === 'function';
  const gmGet = (k, d) => { try { return typeof GM_getValue === 'function' ? GM_getValue(k, d) : d; } catch { return d; } };
  const gmSet = (k, v) => { try { if (typeof GM_setValue === 'function') { GM_setValue(k, v); return true; } } catch {} return false; };
  const gmDel = (k) => { try { if (typeof GM_deleteValue === 'function') GM_deleteValue(k); else gmSet(k, undefined); } catch {} };
  const gmList = () => { try { return typeof GM_listValues === 'function' ? (GM_listValues() || []) : []; } catch { return []; } };
  const gmClip = (t) => { try { if (typeof GM_setClipboard === 'function') { GM_setClipboard(String(t), 'text'); return true; } } catch {} return false; };

  // строки из внешних источников: только текст, с ограничением длины и без управляющих символов
  const cleanStr = (v, n) => {
    const lim = n == null ? 200 : n;
    return (typeof v === 'string' ? v : (typeof v === 'number' && isFinite(v) ? String(v) : ''))
      .replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, lim);
  };
  const asInt = (v, max) => {
    const x = Number(v);
    return Number.isFinite(x) && x >= 0 ? Math.min(Math.floor(x), max == null ? 1e6 : max) : 0;
  };

  // GM_xmlhttpRequest с таймаутом, onabort, проверкой HTTP-статуса и лимитом размера ответа
  const gmReq = (opt) => new Promise((res) => {
    const src = opt || {};
    const maxBytes = asInt(src.maxBytes, 64 * 1024 * 1024) || 2 * 1024 * 1024;
    const timeout = Math.max(1000, +src.timeout || 30000);
    const rest = Object.assign({}, src);
    delete rest.maxBytes;
    let settled = false, req = null;
    const done = (v) => { if (settled) return; settled = true; clearTimeout(guard); res(v); };
    const guard = setTimeout(() => {
      done({ ok: false, err: 'timeout' });
      try { if (req && typeof req.abort === 'function') req.abort(); } catch {}
    }, timeout + 1500);
    const opts = Object.assign({
      method: 'GET', timeout,
      onload: (r) => {
        const status = r && typeof r.status === 'number' ? r.status : 0;
        const text = (r && typeof r.responseText === 'string') ? r.responseText : '';
        if (text.length > maxBytes) return done({ ok: false, err: 'ответ слишком большой', status });
        if (status < 200 || status >= 400) return done({ ok: false, err: 'HTTP ' + status, status, r });
        done({ ok: true, r, status });
      },
      onerror: (e) => done({ ok: false, err: 'network error' }),
      ontimeout: () => done({ ok: false, err: 'timeout' }),
      onabort: () => done({ ok: false, err: 'abort' }),
    }, rest);
    try { req = GM_xmlhttpRequest(opts); } catch (e) { done({ ok: false, err: 'request failed' }); }
  });
  const gmText = async (url, timeout, headers, maxBytes) => {
    const a = await gmReq({ url, method: 'GET', timeout: timeout || 30000, headers: headers || {}, maxBytes, anonymous: true });
    if (!a.ok) throw new Error(a.err || 'request failed');
    return a.r.responseText || '';
  };

  // ────────────────────────────── СОСТОЯНИЕ ──────────────────────────────
  const domains = new Map(); // host → { net: реально загружался, dom: был ссылкой в DOM }
  const info = new Map();    // host → { status:{primary,tag,blocked}, busy }
  let rootOnly = false;
  let linkOnly = (() => { try { return gmGet('__dsnf3_linkonly', true) !== false; } catch { return true; } })(); // по умолчанию «Только трафик»
  let statusMsg = '';
  const SANITY = { t: 0, ok: [], fail: [] }; // контрольные точки последней «Проверить»
  let showResultFn = null; // карточка результата (создаётся в initUI) — важные результаты не исчезают
  let paused = false;      // пауза сбора (пользовательская)
  let hostLimitHit = false;
  let uiOpen = false, uiHidden = false, uiInited = false, uiHost = null, uiShadow = null;

  // пользовательский игнор-лист (маски с *, прекомпиляция RegExp + поддержка IDN)
  const toAsciiHost = (s) => {
    if (!s || /^[\x00-\x7f]+$/.test(s)) return s;
    try { return new URL('http://' + s).hostname; } catch { return s; }
  };
  const parseIgnore = (txt) => {
    const out = [];
    for (let l of String(txt || '').split('\n')) {
      l = l.trim().toLowerCase().replace(/\.+$/, '');
      if (!l || l.startsWith('#')) continue;
      if (l.indexOf('*') === -1) {
        const a = toAsciiHost(l);
        out.push({ exact: a, re: null });
      } else {
        const norm = l.replace(/\*+/g, '*').split('*').map((p) => {
          const seg = p && !/^[\x00-\x7f]+$/.test(p) ? toAsciiHost(p.replace(/^\.+|\.+$/g, '')) : p;
          const pref = p.startsWith('.') && seg && !seg.startsWith('.') ? '.' : '';
          const suff = p.endsWith('.') && seg && !seg.endsWith('.') ? '.' : '';
          return (pref + seg + suff).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
        }).join('.*');
        try { out.push({ exact: '', re: new RegExp('^' + norm + '$') }); } catch {}
      }
    }
    return out;
  };
  const ignoreMatch = (host, arr) => {
    for (const m of arr) {
      if (m.re) { if (m.re.test(host)) return true; }
      else if (m.exact && (host === m.exact || host.endsWith('.' + m.exact))) return true;
    }
    return false;
  };
  const IGNORE = { arr: parseIgnore((() => { try { return gmGet('__dsnf3_ignore', ''); } catch { return ''; } })()) };
  let LINKMODE = (() => { try { const v = gmGet('__dsnf3_linkmode', 'all'); return v === 'internal' || v === 'off' ? v : 'all'; } catch { return 'all'; } })(); // all | internal | off

  // отложенный рендер (без UI во фреймах — просто no-op; в скрытой вкладке не тратим CPU)
  let renderFn = null, renderTimer = 0;
  const renderSoon = () => {
    if (!renderFn || renderTimer || !isTop || document.hidden) return;
    renderTimer = setTimeout(() => { renderTimer = 0; if (document.hidden) return; try { renderFn(); } catch {} }, 200);
  };

  // ────────────────────────────── ДОМЕНЫ ──────────────────────────────
  const PS2 = new Set(('co.uk,org.uk,ac.uk,gov.uk,me.uk,net.uk,sch.uk,com.ua,net.ua,org.ua,in.ua,edu.ua,gov.ua,kiev.ua,com.ru,net.ru,org.ru,pp.ru,com.br,net.br,org.br,com.au,net.au,org.au,edu.au,gov.au,co.nz,net.nz,org.nz,co.jp,ne.jp,or.jp,ac.jp,go.jp,co.kr,or.kr,re.kr,co.in,net.in,org.in,firm.in,gen.in,net.cn,org.cn,gov.cn,edu.cn,com.tw,org.tw,idv.tw,com.hk,org.hk,edu.hk,gov.hk,com.sg,net.sg,org.sg,com.my,net.my,org.my,co.id,or.id,web.id,co.th,or.th,in.th,com.ph,com.vn,com.ar,com.mx,org.mx,gob.mx,com.co,net.co,org.co,com.pe,com.ve,gob.ve,com.ec,com.do,com.gt,com.ni,com.pa,com.py,com.sv,com.uy,com.bo,com.pk,com.bd,com.tr,com.eg,com.sa,com.ng,com.qa,com.kw,com.om,co.il,org.il,ac.il,co.za,com.pl,net.pl,org.pl,com.es,com.pt,com.gr,com.ro,com.hu,com.cz,com.sk,com.bg,com.hr,com.ee,com.lv,com.lt,com.by,com.kz,com.uz,com.ge,com.am,com.az,com.md,co.ke,co.tz,co.ug,com.gh,com.cy,com.mt,com.lb,com.jo,com.bh,github.io,gitlab.io,pages.dev,workers.dev,vercel.app,netlify.app,appspot.com,blogspot.com,herokuapp.com,azurewebsites.net,fly.dev,onrender.com,web.app,firebaseapp.com,translate.goog,cloudfront.net').split(','));

  const getRoot = (host) => {
    const p = host.split('.');
    if (p.length <= 2) return host;
    const two = p.slice(-2).join('.');
    if (PS2.has(two)) return p.slice(-3).join('.');
    return two;
  };

  const baseHref = () => { try { return document.baseURI || location.href; } catch { return location.href; } };

  // ────────────────── ШИФРОВАННЫЙ МОСТ iframe → верхний фрейм ──────────────────
  // Ключ хранится только в GM-хранилище (странице недоступен). Страница видит лишь
  // шифротекст и не может ни прочитать домены встроенных фреймов, ни подделать пакет.
  const randHex = (bytes) => {
    const a = new Uint8Array(bytes);
    try { crypto.getRandomValues(a); } catch { for (let i = 0; i < bytes; i++) a[i] = (Math.random() * 256) | 0; }
    let s = '';
    for (let i = 0; i < bytes; i++) s += a[i].toString(16).padStart(2, '0');
    return s;
  };
  const hash32 = (s, seed) => {
    let h = (seed >>> 0) || 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h >>> 0;
  };
  const BRIDGE_KEY = (() => {
    let k = gmGet('__dsnf3_bridge_key', '');
    if (typeof k !== 'string' || k.length < 32) {
      k = randHex(16);
      gmSet('__dsnf3_bridge_key', k);
      const k2 = gmGet('__dsnf3_bridge_key', ''); // защита от гонки при одновременной загрузке фреймов
      if (typeof k2 === 'string' && k2.length >= 32) k = k2;
    }
    return k;
  })();
  const streamXor = (str, key, nonce) => {
    let s = (hash32(key, 0x9e3779b9) ^ hash32(nonce, 0x85ebca6b)) >>> 0;
    if (!s) s = 0x6d2b79f5;
    let out = '';
    for (let i = 0; i < str.length; i++) {
      s ^= (s << 13) >>> 0; s >>>= 0; s ^= s >>> 17; s ^= (s << 5) >>> 0; s >>>= 0;
      out += String.fromCharCode(str.charCodeAt(i) ^ (s & 0xff));
    }
    return out;
  };
  const bridgeTag = (key, nonce, data) => {
    const a = hash32(key + '|' + nonce + '|' + data, 0x27d4eb2f).toString(16).padStart(8, '0');
    const b = hash32(nonce + '|' + data + '|' + key, 0x165667b1).toString(16).padStart(8, '0');
    return a + b;
  };
  const bridgeSeal = (hosts) => {
    try {
      const nonce = randHex(8);
      const data = btoa(streamXor(JSON.stringify(hosts), BRIDGE_KEY, nonce));
      return { n: nonce, d: data, m: bridgeTag(BRIDGE_KEY, nonce, data) };
    } catch { return null; }
  };
  const seenNonces = new Set();
  const bridgeOpen = (msg) => {
    try {
      if (!msg || typeof msg !== 'object') return null;
      const { n, d, m } = msg;
      if (typeof n !== 'string' || typeof d !== 'string' || typeof m !== 'string') return null;
      if (n.length < 8 || n.length > 32 || d.length > 256 * 1024 || m.length > 64) return null;
      if (seenNonces.has(n)) return null; // защита от replay перехваченного пакета
      if (m !== bridgeTag(BRIDGE_KEY, n, d)) return null;
      seenNonces.add(n);
      if (seenNonces.size > 2000) { const first = seenNonces.values().next().value; seenNonces.delete(first); }
      const arr = JSON.parse(streamXor(atob(d), BRIDGE_KEY, n));
      return Array.isArray(arr) ? arr : null;
    } catch { return null; }
  };

  // передаём и источник: 'net' сильнее 'dom'
  let sendTimer = 0; const pendingSend = new Map();
  const flushSend = () => {
    if (!pendingSend.size || isTop) return;
    const batch = [];
    for (const [h, s] of pendingSend) {
      pendingSend.delete(h);
      batch.push([h, s]);
      if (batch.length >= 1000) break;
    }
    const sealed = bridgeSeal(batch);
    if (sealed) { try { window.top.postMessage({ __dsnf3: sealed }, '*'); } catch {} }
    if (pendingSend.size) scheduleSend();
  };
  const scheduleSend = () => { if (sendTimer) return; sendTimer = setTimeout(() => { sendTimer = 0; flushSend(); }, 700); };

  const INTERNAL_NAME_RE = /(?:^|\.)(?:localhost|local|internal|lan|home\.arpa)$/i;
  const HOST_RE = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$/;
  const addHost = (rawHost, src, rec0, silentSave) => {
    if (paused) return false;
    src = src === 'dom' ? 'dom' : 'net'; // по умолчанию считаем трафиком
    const host = toAsciiHost(String(rawHost || '').toLowerCase().trim().replace(/\.+$/, ''));
    if (!host || host.length > 253) return false;
    if (host === 'localhost' || INTERNAL_NAME_RE.test(host)) return false; // локальные/служебные имена не проверяем
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return false;          // IPv4 — не домен
    if (host.includes(':') || host.includes('[')) return false;      // IPv6
    if (!HOST_RE.test(host)) return false;                           // строгая проверка меток (без .foo / a..b / -foo)
    if (IGNORE.arr.length && ignoreMatch(host, IGNORE.arr)) return false; // пользовательский игнор-лист: не собирать вовсе
    if (src === 'dom' && (!rec0 || !rec0.net)) {                     // режим сбора ссылок (для восстановленных net-доменов не применяется)
      if (LINKMODE === 'off') return false;
      if (LINKMODE === 'internal' && getRoot(host) !== getRoot(location.hostname)) return false;
    }
    const rec = domains.get(host);
    if (rec) {                                                       // источник дополняем даже у знакомых
      const had = rec[src];
      rec[src] = true;
      if (!rec0 && had) return false;
      if (!isTop) { const prev = pendingSend.get(host); if (prev !== 'net') pendingSend.set(host, src); scheduleSend(); }
      if (!silentSave) scheduleSave();
      renderSoon();
      return false;
    }
    if (domains.size >= CFG.limits.maxHosts) { hostLimitHit = true; return false; }
    domains.set(host, rec0 ? { net: !!rec0.net, dom: !!rec0.dom } : { net: src === 'net', dom: src === 'dom' });
    if (!isTop) {
      const prev = pendingSend.get(host);
      if (prev !== 'net') pendingSend.set(host, src);
      scheduleSend();
    }
    if (!silentSave) scheduleSave();
    renderSoon();
    return true;
  };

  const addUrl = (raw, src, base) => {
    if (paused) return;
    if (raw && typeof raw === 'object' && typeof raw.href === 'string') raw = raw.href;
    if (!raw || typeof raw !== 'string') return;
    const s = raw.trim();
    if (!s || s.length > 8192 || /^(?:data|javascript|mailto|tel|about|blob):/i.test(s)) return;
    try {
      const u = new URL(s, base || baseHref());
      if (u.protocol === 'http:' || u.protocol === 'https:' || u.protocol === 'ws:' || u.protocol === 'wss:') { addHost(u.hostname, src); return; }
      // stun:/turn: пишутся без «//», URL их не парсит — вытаскиваем вручную (учитываем user:pass@ и ;transport=)
      if (/^(stun|stuns|turn|turns):/i.test(u.protocol)) {
        const m = /^[a-z]+:(?:\/\/)?(?:[^@/?#;]+@)?(\[[^\]]+\]|[^/:?#;]+)/i.exec(s);
        if (m && m[1] && m[1][0] !== '[') addHost(m[1], src);
      }
    } catch {}
  };
  if (isTop) {
    try {
      // Подлинность пакета проверяет MAC с ключом из GM-хранилища (странице ключ недоступен),
      // поэтому проверка e.source не нужна и не ломается в разных песочницах менеджеров.
      window.addEventListener('message', (e) => {
        try {
          if (!e || !e.data || typeof e.data !== 'object') return;
          const arr = bridgeOpen(e.data.__dsnf3);
          if (!arr) return;
          arr.slice(0, 1000).forEach((p) => {
            if (Array.isArray(p) && typeof p[0] === 'string' && (p[1] === 'net' || p[1] === 'dom')) addHost(p[0], p[1]);
          });
        } catch {}
      });
    } catch {}
  }

  // ────────────────── ПЕРЕХВАТ ЗАПРОСОВ (в контексте страницы) ──────────────────
  // В Chromium используем Proxy: сохраняются name/length/статика, new.target и запрет вызова без new.
  // В Firefox exportFunction создаёт не-конструкторную обёртку без prototype/констант (WebSocket.OPEN),
  // поэтому в Firefox патчим только обычные методы (fetch/XHR/sendBeacon), не ломая конструкторы.
  const PATCH_PROXY = (() => { try { return typeof exportFunction !== 'function' && typeof Proxy === 'function'; } catch { return false; } })();
  let pagePatched = false;
  const patchPage = () => {
    if (pagePatched) return;
    pagePatched = true;
    try {
      const of_ = uw.fetch;
      if (typeof of_ === 'function') {
        const onFetch = (args) => { try { const a = args[0]; addUrl(typeof a === 'string' ? a : (a && (a.url || a.href))); } catch {} };
        if (PATCH_PROXY) {
          uw.fetch = toPage(new Proxy(of_, { apply(t, thisArg, args) { onFetch(args); return Reflect.apply(t, thisArg, args); } }));
        } else {
          uw.fetch = toPage(function () { onFetch(arguments); return of_.apply(this, arguments); });
        }
      }
    } catch {}
    try {
      const xp = uw.XMLHttpRequest && uw.XMLHttpRequest.prototype;
      const oo = xp && xp.open;
      if (typeof oo === 'function') {
        const onOpen = (args) => { try { addUrl(args[1]); } catch {} };
        xp.open = PATCH_PROXY
          ? toPage(new Proxy(oo, { apply(t, thisArg, args) { onOpen(args); return Reflect.apply(t, thisArg, args); } }))
          : toPage(function (_, url) { onOpen([_, url]); return oo.apply(this, arguments); });
      }
    } catch {}
    if (PATCH_PROXY) {
      const makeCtor = (Orig, extract, label) => new Proxy(Orig, {
        construct(target, args, newTarget) { try { extract(args); } catch {} return Reflect.construct(target, args, newTarget); },
        apply() { throw new TypeError("Failed to construct '" + label + "': Please use the 'new' operator"); },
      });
      try {
        const OW = uw.WebSocket;
        if (typeof OW === 'function') uw.WebSocket = makeCtor(OW, (args) => addUrl(args[0]), 'WebSocket');
      } catch {}
      try {
        const OE = uw.EventSource;
        if (typeof OE === 'function') uw.EventSource = makeCtor(OE, (args) => addUrl(args[0]), 'EventSource');
      } catch {}
      try {
        const extractRtc = (cfg) => {
          ((cfg && cfg.iceServers) || []).forEach((sv) => [].concat((sv && (sv.urls || sv.url)) || []).forEach((u) => addUrl(u)));
        };
        const patchRtc = (prop) => {
          const Orig = uw[prop];
          if (typeof Orig !== 'function') return;
          uw[prop] = makeCtor(Orig, (args) => extractRtc(args[0]), 'RTCPeerConnection');
          const osc = Orig.prototype && Orig.prototype.setConfiguration;
          if (typeof osc === 'function') {
            Orig.prototype.setConfiguration = new Proxy(osc, {
              apply(t, thisArg, args) { try { extractRtc(args[0]); } catch {} return Reflect.apply(t, thisArg, args); },
            });
          }
        };
        patchRtc('RTCPeerConnection');
        patchRtc('webkitRTCPeerConnection');
      } catch {}
    }
    try {
      const NP = Object.getPrototypeOf(uw.navigator);
      const ob = NP && NP.sendBeacon;
      if (typeof ob === 'function') {
        const onBeacon = (args) => { try { addUrl(args[0]); } catch {} };
        NP.sendBeacon = PATCH_PROXY
          ? toPage(new Proxy(ob, { apply(t, thisArg, args) { onBeacon(args); return Reflect.apply(t, thisArg, args); } }))
          : toPage(function (u, d) { onBeacon([u, d]); return ob.call(this, u, d); });
      }
    } catch {}
  };

  // ────────────────── СЕТЕВОЙ БУФЕР БРАУЗЕРА ──────────────────
  let perfObs = null;
  const attachPerf = (buffered) => {
    if (!perfObs) return;
    try { perfObs.observe(buffered ? { type: 'resource', buffered: true } : { type: 'resource' }); } catch { try { perfObs.observe({ entryTypes: ['resource'] }); } catch {} }
  };
  try { performance.setResourceTimingBufferSize && performance.setResourceTimingBufferSize(5000); } catch {}
  try {
    perfObs = new PerformanceObserver((l) => {
      if (paused) return;
      l.getEntries().forEach((e) => {
        // спекулятивные запросы Chrome (prefetch/prerender ссылок из выдачи) —
        // по смыслу это «ссылки», а не трафик страницы
        const spec = e.deliveryType === 'prefetch' || e.deliveryType === 'prerender';
        if (typeof e.name === 'string') addUrl(e.name, spec ? 'dom' : 'net');
      });
    });
    attachPerf(true);
  } catch { perfObs = null; }

  // ────────────────── СКАН DOM И CSS (пакетно, с бюджетом времени) ──────────────────
  const URL_RE = /url\(\s*['"]?([^'")\s]+)['"]?\s*\)/gi;
  const IMPORT_RE = /@import\s+(?:url\(\s*)?(?:['"]([^'"]+)['"]|([^'"\s);]+))/gi;
  const cssTextUrls = (txt, base) => {
    if (!txt || paused) return;
    const s = String(txt).slice(0, 512 * 1024);
    URL_RE.lastIndex = 0; let m, n = 0;
    while ((m = URL_RE.exec(s)) && n++ < 2000) {
      const u = m[1];
      if (!u || /^data:/i.test(u)) continue;
      try { addUrl(u.slice(0, 4096), 'dom', base); } catch {}
    }
    IMPORT_RE.lastIndex = 0; n = 0;
    while ((m = IMPORT_RE.exec(s)) && n++ < 2000) {
      const u = m[1] || m[2];
      if (!u || /^data:/i.test(u)) continue;
      try { addUrl(u.slice(0, 4096), 'dom', base); } catch {}
    }
  };

  const ATTRS = ['src', 'href', 'data-src', 'data-href', 'poster', 'action', 'formaction', 'data', 'background'];
  const SEL = 'style,[src],[href],[data-src],[data-href],[poster],[action],[formaction],[data],[background],[srcset],[imagesrcset],[style],[ping]';
  const scanSrcset = (ss) => {
    if (!ss) return;
    ss = String(ss).slice(0, 8192);
    let i = 0;
    while (i < ss.length) {
      while (i < ss.length && /[\s,]/.test(ss[i])) i++;
      if (i >= ss.length) break;
      if (ss.slice(i, i + 5).toLowerCase() === 'data:') {
        while (i < ss.length && !/\s/.test(ss[i])) i++;
        while (i < ss.length && ss[i] !== ',') i++;
        continue;
      }
      const st = i;
      while (i < ss.length && !/\s/.test(ss[i])) i++;
      let u = ss.slice(st, i);
      const hadComma = u.endsWith(',');
      if (hadComma) u = u.replace(/,+$/, '');
      if (u) addUrl(u, 'dom');
      if (!hadComma) while (i < ss.length && ss[i] !== ',') i++;
    }
  };
  const scanEl = (el) => {
    if (paused || !el || el.nodeType !== 1) return;
    try {
      const g = (a) => { const v = el.getAttribute && el.getAttribute(a); return typeof v === 'string' ? v.slice(0, 8192) : ''; };
      for (const a of ATTRS) { const v = g(a); if (v) addUrl(v, 'dom'); }
      const ss = g('srcset'); if (ss) scanSrcset(ss);
      const iss = g('imagesrcset'); if (iss) scanSrcset(iss);
      const ping = g('ping'); if (ping) ping.split(/\s+/).slice(0, 20).forEach((u) => { if (u) addUrl(u, 'dom'); });
      const st = g('style'); if (st) cssTextUrls(st);
      if (el.tagName === 'STYLE' && el.textContent) cssTextUrls(el.textContent.slice(0, 512 * 1024));
    } catch {}
  };
  const scanShadowChildren = (node, budget, depth) => {
    if (paused || !node || budget.n > budget.max || depth > 5) return;
    const ch = node.children;
    if (!ch || !ch.length) return;
    for (let i = 0; i < ch.length; i++) {
      if (budget.n++ > budget.max) return;
      const el = ch[i];
      if (el.shadowRoot) scanSubtree(el.shadowRoot, budget, depth + 1);
      if (el.children && el.children.length) scanShadowChildren(el, budget, depth);
    }
  };
  const scanSubtree = (root, budget, depth) => {
    if (paused || !root || !budget || budget.n > budget.max || depth > 5) return;
    if (root.nodeType === 1) scanEl(root);
    let list = null;
    try { list = root.querySelectorAll ? root.querySelectorAll(SEL) : null; } catch {}
    if (list) for (const el of list) { if (budget.n++ > budget.max) return; scanEl(el); }
    if (root.nodeType === 1 && root.shadowRoot) scanSubtree(root.shadowRoot, budget, depth + 1);
    scanShadowChildren(root, budget, depth);
  };
  const scanSheets = () => {
    if (paused) return;
    try {
      let rules = 0;
      for (const sh of document.styleSheets) {
        let list = null;
        try { list = sh.cssRules; } catch { continue; }
        if (!list) continue;
        const base = (typeof sh.href === 'string' && sh.href) || baseHref();
        for (const r of list) {
          if (++rules > 5000) return;
          if (r && r.cssText) cssTextUrls(r.cssText.slice(0, 8192), base);
        }
      }
    } catch {}
  };

  const WATCH_OPTS = {
    childList: true, subtree: true, attributes: true,
    attributeFilter: ['src', 'href', 'data-src', 'data-href', 'poster', 'action', 'formaction', 'data', 'background', 'srcset', 'imagesrcset', 'style', 'ping'],
  };
  let watchObs = null, scanFlush = 0;
  const scanQueue = new Map(); // node → deep (true — обойти поддерево, false — только сам элемент)
  const stopScanFlush = () => {
    if (!scanFlush) return;
    try { if (typeof cancelIdleCallback === 'function' && typeof requestIdleCallback === 'function') cancelIdleCallback(scanFlush); } catch {}
    try { clearTimeout(scanFlush); } catch {}
    scanFlush = 0;
  };
  const scheduleScanFlush = () => {
    if (scanFlush || paused || !scanQueue.size) return;
    const run = () => {
      scanFlush = 0;
      if (paused) { scanQueue.clear(); return; }
      const budget = { n: 0, max: 300 };
      const t0 = performance.now();
      for (const [node, deep] of scanQueue) {
        scanQueue.delete(node);
        if (deep) scanSubtree(node, budget, 0); else scanEl(node);
        if (budget.n > budget.max || performance.now() - t0 > 8) break;
      }
      if (scanQueue.size) scheduleScanFlush();
    };
    if (typeof requestIdleCallback === 'function') scanFlush = requestIdleCallback(run, { timeout: 300 });
    else scanFlush = setTimeout(run, 60);
  };
  const queueScan = (node, deep) => {
    if (paused || !node) return;
    if (deep) scanQueue.set(node, true);
    else if (!scanQueue.has(node)) scanQueue.set(node, false);
    if (scanQueue.size > 4000) { // предохранитель от гигантских SPA-всплесков
      let i = 0;
      for (const k of scanQueue.keys()) { scanQueue.delete(k); if (++i >= 1000) break; }
    }
    scheduleScanFlush();
  };
  let sheetTimer = 0;
  const scheduleSheetScan = () => {
    if (paused || sheetTimer) return;
    sheetTimer = setTimeout(() => { sheetTimer = 0; scanSheets(); }, 1500);
  };
  const startWatch = () => {
    if (watchObs) { try { watchObs.disconnect(); } catch {} watchObs = null; }
    try { scanSubtree(document.documentElement, { n: 0, max: 2000 }, 0); } catch {}
    try {
      watchObs = new MutationObserver((ms) => {
        if (paused) return;
        for (const m of ms) {
          if (m.type === 'attributes') queueScan(m.target, false);
          else m.addedNodes.forEach((n) => {
            if (n.nodeType !== 1) return;
            queueScan(n, true);
            if (n.tagName === 'LINK' || n.tagName === 'STYLE') scheduleSheetScan();
          });
        }
      });
      watchObs.observe(document.documentElement, WATCH_OPTS);
    } catch {}
  };
  if (document.documentElement) startWatch();
  else {
    // document-start: documentElement ещё нет — дождёмся его появления
    try {
      const boot = new MutationObserver(() => { if (document.documentElement) { boot.disconnect(); startWatch(); } });
      boot.observe(document, { childList: true });
    } catch {}
  }

  // пауза/возобновление сбора: отключаем наблюдатели и перестаём принимать новые домены
  const setPaused = (v) => {
    paused = !!v;
    try {
      if (paused) {
        if (watchObs) watchObs.disconnect();
        if (perfObs) perfObs.disconnect();
        stopScanFlush();
        scanQueue.clear();
      } else {
        if (watchObs && document.documentElement) watchObs.observe(document.documentElement, WATCH_OPTS);
        attachPerf(false);
        scanSheets();
        if (queue.length && !running && !stopReq) runChecks();
      }
    } catch {}
    renderSoon();
  };

  // ────────────────── СОХРАНЕНИЕ МЕЖДУ ПЕРЕХОДАМИ (GM-хранилище, недоступно странице) ──────────────────
  const originKey = () => '__dsnf3_set2::' + location.origin;
  let sessionStart = Date.now();
  let dirtySave = false;
  const sanitizeCounts = (c) => {
    const out = {};
    if (!c || typeof c !== 'object') return out;
    for (const k of CHB_PRIO) { const n = asInt(c[k], 1e6); if (n) out[k] = n; }
    return out;
  };
  let saveTimer = 0;
  const packInfoEntry = (s) => {
    if (!s) return null;
    const e = {};
    if (s.status) e.status = { p: cleanStr(s.status.primary, 20), t: cleanStr(s.status.tag, CFG.limits.maxStr), b: !!s.status.blocked };
    if (typeof s.ms === 'number' && isFinite(s.ms)) e.ms = asInt(s.ms, 1e6);
    if (s.route) e.route = { direct: !!s.route.direct, rejected: !!s.route.rejected, via: cleanStr(s.route.via, 200), rule: cleanStr(s.route.rule, 160), inferred: !!s.route.inferred };
    if (s.reg && s.reg.total) e.reg = { counts: sanitizeCounts(s.reg.counts), total: asInt(s.reg.total, 1e6), winner: cleanStr(s.reg.winner, 30) || null };
    if (s.regStatic) e.regStatic = { blocked: !!s.regStatic.blocked, org: cleanStr(s.regStatic.org, 120), loc: cleanStr(s.regStatic.loc, 120), cdn: Array.isArray(s.regStatic.cdn) ? s.regStatic.cdn.slice(0, 4).map((v) => cleanStr(v, 40)).filter(Boolean) : [], subnets: asInt(s.regStatic.subnets, 1e6), rkn: cleanStr(s.regStatic.rkn, 120) };
    return Object.keys(e).length ? e : null;
  };
  const saveNow = (force) => {
    if (!isTop) return;
    if (!force && !dirtySave) return;
    try {
      const prev = gmGet(originKey(), null);
      // Если другая вкладка очистила список после нашего старта — не воскрешаем старые данные
      if (prev && typeof prev === 'object' && typeof prev.clearedAt === 'number' && prev.clearedAt > sessionStart) {
        dirtySave = false;
        return;
      }
      const mergedHosts = new Map();
      const mergedSt = {};
      if (prev && typeof prev === 'object' && Array.isArray(prev.hosts)) {
        for (const item of prev.hosts) {
          if (mergedHosts.size >= CFG.limits.saveHosts) break;
          if (!Array.isArray(item) || typeof item[0] !== 'string') continue;
          mergedHosts.set(item[0], [item[0], item[1] ? 1 : 0, item[2] ? 1 : 0]);
        }
        if (prev.st && typeof prev.st === 'object') {
          for (const k of Object.keys(prev.st)) if (mergedHosts.has(k)) mergedSt[k] = prev.st[k];
        }
      }
      for (const [h, rec] of domains) {
        const ex = mergedHosts.get(h);
        if (ex) {
          ex[1] = (ex[1] || rec.net) ? 1 : 0;
          ex[2] = (ex[2] || rec.dom) ? 1 : 0;
        } else if (mergedHosts.size < CFG.limits.saveHosts) {
          mergedHosts.set(h, [h, rec.net ? 1 : 0, rec.dom ? 1 : 0]);
        }
        const e = packInfoEntry(info.get(h));
        if (e) mergedSt[h] = Object.assign({}, mergedSt[h] || {}, e);
      }
      const hosts = [...mergedHosts.values()];
      if (!hosts.length && !Object.keys(mergedSt).length) { dirtySave = false; return; }
      gmSet(originKey(), { v: 2, t: Date.now(), hosts, st: mergedSt });
      dirtySave = false;
    } catch {}
  };
  function scheduleSave() {
    if (!isTop) return;
    dirtySave = true;
    if (saveTimer) return;
    saveTimer = setTimeout(() => { saveTimer = 0; saveNow(false); }, 3000);
  }
  const pruneStoredOrigins = () => {
    if (!isTop) return;
    try {
      const last = gmGet('__dsnf3_prune_t', 0);
      const now = Date.now();
      if (last && now - last < 6 * 60 * 60 * 1000) return;
      gmSet('__dsnf3_prune_t', now);
      const keys = gmList().filter((k) => typeof k === 'string' && k.startsWith('__dsnf3_set2::'));
      const alive = [];
      for (const k of keys) {
        const d = gmGet(k, null);
        const t = d && typeof d === 'object' ? (+d.t || +d.clearedAt || 0) : 0;
        if (!t || now - t > 7 * 24 * 60 * 60 * 1000) gmDel(k);
        else alive.push({ k, t });
      }
      if (alive.length > 60) {
        alive.sort((a, b) => a.t - b.t);
        for (let i = 0; i < alive.length - 60; i++) gmDel(alive[i].k);
      }
    } catch {}
  };
  const restore = () => {
    if (!isTop) return;
    try { sessionStorage.removeItem(SKEY); } catch {} // старый page-readable формат больше не используем
    pruneStoredOrigins();
    try {
      const d = gmGet(originKey(), null);
      if (!d || typeof d !== 'object' || !Array.isArray(d.hosts)) return;
      if (d.t && Date.now() - d.t > 7 * 24 * 60 * 60 * 1000) return;
      let n = 0;
      for (const item of d.hosts) {
        if (++n > CFG.limits.maxHosts) break;
        if (typeof item === 'string') { addHost(item, 'dom', { net: false, dom: true }, true); continue; }
        if (!Array.isArray(item) || typeof item[0] !== 'string') continue;
        const net = !!item[1], dom = !!item[2];
        addHost(item[0], net ? 'net' : 'dom', { net, dom: dom || !net }, true);
      }
      const st = d.st && typeof d.st === 'object' ? d.st : {};
      for (const h of domains.keys()) {
        const x = st[h];
        if (!x || typeof x !== 'object') continue;
        const rec = { status: null, busy: false, route: null, reg: null, regStatic: null, ms: typeof x.ms === 'number' ? asInt(x.ms, 1e6) : null };
        if (x.status && typeof x.status === 'object') rec.status = { primary: cleanStr(x.status.p, 20), tag: cleanStr(x.status.t, CFG.limits.maxStr), blocked: !!x.status.b };
        if (x.route && typeof x.route === 'object') rec.route = { direct: !!x.route.direct, rejected: !!x.route.rejected, via: cleanStr(x.route.via, 200), rule: cleanStr(x.route.rule, 160), inferred: !!x.route.inferred };
        if (x.reg && typeof x.reg === 'object' && asInt(x.reg.total, 1e6) > 0) rec.reg = { counts: sanitizeCounts(x.reg.counts), total: asInt(x.reg.total, 1e6), winner: cleanStr(x.reg.winner, 30) || null, cached: true };
        if (x.regStatic && typeof x.regStatic === 'object') rec.regStatic = { blocked: !!x.regStatic.blocked, org: cleanStr(x.regStatic.org, 120), loc: cleanStr(x.regStatic.loc, 120), cdn: Array.isArray(x.regStatic.cdn) ? x.regStatic.cdn.slice(0, 4).map((v) => cleanStr(v, 40)).filter(Boolean) : [], rkn: cleanStr(x.regStatic.rkn, 120), subnets: asInt(x.regStatic.subnets, 1e6) };
        info.set(h, rec);
      }
      if (st && Object.keys(st).length > domains.size) info.forEach((v, k) => { if (!domains.has(k)) info.delete(k); });
    } catch {}
  };
  window.addEventListener('pagehide', () => {
    if (saveTimer) { clearTimeout(saveTimer); saveTimer = 0; }
    if (isTop) saveNow(false);
    flushSend();
  });

  // ────────────────── РЕЕСТР ЗАБЛОКИРОВАННЫХ (antifilter) ──────────────────
  const REG = { dom: null, ips: null, nets: null, wide: null, t: 0, domCount: 0, netCount: 0, loading: false, err: '', promise: null };

  const ip2int = (s) => {
    const p = String(s).split('.');
    if (p.length !== 4 || !p.every((x) => /^\d+$/.test(x) && +x <= 255)) return null;
    return (((+p[0] << 24) | (+p[1] << 16) | (+p[2] << 8) | +p[3]) >>> 0);
  };
  const isPrivateV4Int = (n) => {
    const inNet = (base, mask) => ((n & mask) >>> 0) === (base >>> 0);
    return inNet(0x00000000, 0xff000000) || inNet(0x0a000000, 0xff000000) || inNet(0x64400000, 0xffc00000) ||
      inNet(0x7f000000, 0xff000000) || inNet(0xa9fe0000, 0xffff0000) || inNet(0xac100000, 0xfff00000) ||
      inNet(0xc0a80000, 0xffff0000) || inNet(0xc0000000, 0xffffff00) || inNet(0xc6120000, 0xfffe0000) ||
      inNet(0xe0000000, 0xf0000000) || inNet(0xf0000000, 0xf0000000);
  };
  // локальные/приватные/служебные адреса (вкл. IPv4-mapped и сжатые/полные формы IPv6)
  const isPrivateHost = (raw) => {
    const h = String(raw || '').toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    if (!h) return true;
    if (h === 'localhost' || h === '::1' || h === '::' || h === '0.0.0.0') return true;
    if (h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan') || h.endsWith('.home.arpa')) return true;
    const n = ip2int(h);
    if (n !== null) return isPrivateV4Int(n);
    if (h.includes(':')) {
      const noZone = h.split('%')[0];
      if (/^(?:0{1,4}:){7}0{0,3}[01]$/.test(noZone) || /^::0{0,3}[01]$/.test(noZone)) return true; // :: / ::1 в развёрнутой форме
      // IPv4-mapped IPv6: ::ffff:127.0.0.1 или ::ffff:7f00:1 (и полная форма 0:0:0:0:0:ffff:...)
      const mDec = /^(?:::|(?:0{1,4}:){5})ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(noZone);
      if (mDec) { const v4 = ip2int(mDec[1]); return v4 === null ? true : isPrivateV4Int(v4); }
      const mHex = /^(?:::|(?:0{1,4}:){5})ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(noZone);
      if (mHex) { const v4 = (((parseInt(mHex[1], 16) << 16) | parseInt(mHex[2], 16)) >>> 0); return isPrivateV4Int(v4); }
      return /^(?:fc|fd|fe[89ab]|ff)/.test(noZone);
    }
    return false;
  };
  const applyReg = (dText, nText) => {
    const set = new Set();
    (dText || '').split('\n').forEach((l) => {
      l = l.trim().toLowerCase().replace(/\.+$/, '');
      if (!l || l.startsWith('#')) return;
      if (l.startsWith('*.')) l = l.slice(2);
      if (l && l.includes('.') && /^[a-z0-9._-]+$/.test(l)) set.add(l);
    });
    const ips = new Set(); // /32 одиночные IP храним в Set (O(1) поиск, меньше RAM)
    const nets = new Map(); const wide = []; let netCount = 0;
    (nText || '').split('\n').forEach((l) => {
      l = l.trim();
      if (!l || l.startsWith('#')) return;
      const cut = l.indexOf('/');
      const ip = (cut === -1 ? l : l.slice(0, cut)).trim();
      const bits = cut === -1 ? 32 : +l.slice(cut + 1);
      if (!(bits >= 0 && bits <= 32)) return;
      const n = ip2int(ip); if (n === null) return;
      if (bits === 32) { ips.add(n); netCount++; return; }
      const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
      const net = (n & mask) >>> 0;
      const entry = { net, mask };
      if (bits < 8) wide.push(entry);
      else { const o = net >>> 24; if (!nets.has(o)) nets.set(o, []); nets.get(o).push(entry); }
      netCount++;
    });
    REG.dom = set; REG.ips = ips; REG.nets = nets; REG.wide = wide; REG.domCount = set.size; REG.netCount = netCount;
  };
  const ipInReg = (ip) => {
    if (!REG.nets && !REG.ips) return false;
    const n = ip2int(ip); if (n === null) return false;
    if (REG.ips && REG.ips.has(n)) return true;
    const test = (e) => ((n & e.mask) >>> 0) === e.net;
    const arr = REG.nets ? REG.nets.get(n >>> 24) : null;
    return (arr ? arr.some(test) : false) || (REG.wide ? REG.wide.some(test) : false);
  };
  const domInReg = (host) => {
    if (!REG.dom) return false;
    if (REG.dom.has(host)) return true;
    let i = host.indexOf('.');
    while (i !== -1) { if (REG.dom.has(host.slice(i + 1))) return true; i = host.indexOf('.', i + 1); }
    return false;
  };
  const loadLists = (force) => {
    if (!hasGM) { REG.err = 'нет GM_xmlhttpRequest'; return Promise.resolve(false); }
    if (!force && REG.dom && REG.domCount > 0) return Promise.resolve(true);
    if (!force) {
      const c = gmGet('__dsnf3_reg', null);
      if (c && c.t && Date.now() - c.t < CFG.listTtlMs && typeof c.d === 'string' && c.d.trim().length > 0) {
        applyReg(c.d, c.n || '');
        if (REG.domCount > 0) { REG.t = c.t; return Promise.resolve(true); }
      }
    }
    if (REG.loading) return REG.promise;
    REG.loading = true; REG.err = '';
    REG.promise = (async () => {
      try {
        const [d, s, ip] = await Promise.all([
          gmText(CFG.lists.domains, 120000, null, 64 * 1024 * 1024),
          gmText(CFG.lists.subnet, 120000, null, 64 * 1024 * 1024).catch(() => ''),
          gmText(CFG.lists.ip, 120000, null, 64 * 1024 * 1024).catch(() => ''),
        ]);
        const netCombined = (s ? s + '\n' : '') + (ip || '');
        applyReg(d, netCombined);
        if (REG.domCount === 0) throw new Error('пустой список доменов');
        REG.t = Date.now();
        gmSet('__dsnf3_reg', { t: REG.t, d, n: netCombined }); // если не влезет в кэш — просто без кэша
        renderSoon();
        return true;
      } catch (e) {
        REG.err = 'списки реестра не загрузились';
        renderSoon();
        return false;
      } finally { REG.loading = false; }
    })();
    return REG.promise;
  };

  // ────────────────── МАРШРУТ: Clash API (Podkop/Forkop/NetShift на роутере, sing-box/clash на ПК) ──────────────────
  const ROUTE = { base: null, secret: '', ok: false, ver: '', hostIdx: new Map(), ipIdx: new Map(), lastPoll: 0, timer: 0, echo: null, busy: false, fails: 0, pollPromise: null };

  const routeHeaders = () => (ROUTE.secret ? { Authorization: 'Bearer ' + ROUTE.secret } : {});
  const privateRouteUrl = (raw) => {
    try {
      const u = new URL(String(raw || '').trim());
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      if (u.username || u.password) return null;
      if (!isPrivateHost(u.hostname)) return null;
      return u;
    } catch { return null; }
  };
  const readJson = (text) => { try { const j = JSON.parse(text); return j && typeof j === 'object' ? j : null; } catch { return null; } };
  const tryRouteUrl = async (url) => {
    const u0 = privateRouteUrl(url);
    if (!u0) return { ok: false, authErr: false };
    const clean = (u0.origin + u0.pathname).replace(/\/+$/, '');
    const candidates = [clean];
    if (u0.origin !== clean) candidates.push(u0.origin); // пользователь часто вставляет адрес дашборда с /ui — пробуем и корень
    let authErr = false;
    for (const c of candidates) {
      try {
        const a = await gmReq({ url: c + '/version', method: 'GET', timeout: 2500, headers: routeHeaders(), maxBytes: 64 * 1024 });
        if (a.status === 401 || a.status === 403) { authErr = true; continue; }
        if (!a.ok || !a.r || a.r.status !== 200) continue;
        const j = readJson(a.r.responseText);
        if (!j || typeof j.version !== 'string') continue;
        const chk = await gmReq({ url: c + '/connections', method: 'GET', timeout: 2500, headers: routeHeaders(), maxBytes: 1024 * 1024 });
        if (chk.status === 401 || chk.status === 403) { authErr = true; continue; }
        if (!chk.ok || !chk.r || chk.r.status !== 200) continue;
        const cj = readJson(chk.r.responseText);
        if (!cj || !Array.isArray(cj.connections)) continue;
        ROUTE.base = c; ROUTE.ok = true; ROUTE.fails = 0; ROUTE.ver = cleanStr(j.version, 60);
        buildRouteIndex(cj.connections);
        applyRoutesToDomains();
        return { ok: true, authErr: false };
      } catch {}
    }
    return { ok: false, authErr };
  };
  const connectRoute = async (url, secret, save) => {
    if (!hasGM) return { ok: false, msg: 'GM недоступен' };
    if (!privateRouteUrl(url)) return { ok: false, msg: 'Можно подключаться только к локальным адресам: 127.0.0.1, 192.168.x.x, 10.x, 172.16–31.x, localhost.' };
    stopRoutePolling();
    ROUTE.secret = cleanStr(secret, 256);
    ROUTE.ok = false;
    const res = await tryRouteUrl(url);
    if (res.ok) {
      if (save) gmSet('__dsnf3_route', { url: ROUTE.base, secret: ROUTE.secret });
      startRoutePolling();
      return { ok: true, msg: 'Подключено: ' + ROUTE.base + (ROUTE.ver ? ' (ядро ' + ROUTE.ver + ')' : '') };
    }
    if (res.authErr) return { ok: false, msg: 'Неверный или отсутствует секрет Clash API (HTTP 401).' };
    return { ok: false, msg: 'Не отвечает. Включите Clash API/дашборд на роутере (обычно порт 9090) и проверьте адрес.' };
  };
  const detectRoute = async () => {
    if (!hasGM || ROUTE.ok || ROUTE.busy) return;
    ROUTE.busy = true;
    try {
      const saved = gmGet('__dsnf3_route', null);
      const savedUrl = saved && typeof saved.url === 'string' ? saved.url : '';
      const savedSecret = saved && typeof saved.secret === 'string' ? saved.secret : '';
      if (savedUrl && (await connectRoute(savedUrl, savedSecret, false)).ok) return;
      // Сохранённый секрет НЕ отправляем на чужие адреса автоперебора (защита от утечки в чужой Wi-Fi)
      for (const u of CFG.route.candidates) {
        if (paused) return;
        if ((await connectRoute(u, '', false)).ok) return;
      }
    } finally { ROUTE.busy = false; renderSoon(); }
  };
  const buildRouteIndex = (conns) => {
    const now = Date.now();
    for (const c of (Array.isArray(conns) ? conns : [])) {
      try {
        if (!c || typeof c !== 'object') continue;
        const m = c.metadata && typeof c.metadata === 'object' ? c.metadata : {};
        const host = cleanStr(m.host || m.sni || m.serverName, 253).toLowerCase().replace(/\.+$/, '');
        const chains = Array.isArray(c.chains) ? c.chains.slice(0, 8).map((x) => cleanStr(x, 80)).filter(Boolean) : [];
        const ip = ip2int(m.destinationIP) !== null ? m.destinationIP : '';
        if (!host && !ip) continue;
        // В Clash/Mihomo/sing-box chains[0] — конечный outbound; группы вроде "RKN-Bypass" стоят выше по цепочке
        const leaf = chains[0] || '';
        const rejected = /^(?:reject|reject-drop|block|drop|blackhole)$/i.test(leaf);
        const direct = !rejected && (/^(?:direct|direct[-_]|bypass[-_]direct|freedom)$/i.test(leaf) || (chains.length === 1 && /^direct\b/i.test(leaf)));
        const ent = { via: chains.join('→').slice(0, 300) || '?', direct, rejected, rule: cleanStr([c.rule, c.rulePayload].filter(Boolean).join(':'), 160), ip, t: now };
        if (host && host.includes('.') && !isPrivateHost(host)) ROUTE.hostIdx.set(host, ent);
        if (ip) ROUTE.ipIdx.set(ip, ent);
      } catch {}
    }
    const prune = (map) => {
      if (map.size > CFG.limits.routeIdx) for (const [k, v] of map) if (now - v.t > 300000) map.delete(k);
      if (map.size > CFG.limits.routeIdx * 2) { let n = map.size - CFG.limits.routeIdx; for (const k of map.keys()) { map.delete(k); if (--n <= 0) break; } }
    };
    prune(ROUTE.hostIdx); prune(ROUTE.ipIdx);
  };
  const matchRoute = (host, ips) => {
    if (!ROUTE.ok) return null;
    let ent = ROUTE.hostIdx.get(host);
    let approx = false;
    if (!ent) {
      const root = getRoot(host);
      let i = host.indexOf('.');
      while (i !== -1 && !ent) {
        const cand = host.slice(i + 1);
        if (cand.length < root.length) break; // не поднимаемся выше корневого домена (pages.dev / co.uk)
        ent = ROUTE.hostIdx.get(cand);
        if (ent) approx = true;
        i = host.indexOf('.', i + 1);
      }
    }
    if (!ent && ips) {
      for (const ip of ips) { const e = ROUTE.ipIdx.get(ip); if (e) { ent = e; approx = true; break; } }
    }
    return ent ? { direct: ent.direct, rejected: !!ent.rejected, via: ent.via, rule: ent.rule, inferred: approx } : null;
  };
  const applyRoutesToDomains = () => {
    let touched = false;
    for (const h of domains.keys()) {
      const existing = info.get(h);
      if (!existing || !existing.route || existing.route.inferred || Date.now() - (existing.routeT || 0) > 60000) {
        const r = matchRoute(h, existing && existing.ips);
        if (r) {
          const s = existing || {};
          if (!existing) info.set(h, s);
          s.route = r; s.routeT = Date.now(); touched = true;
        }
      }
    }
    if (touched) { scheduleSave(); renderSoon(); }
    return touched;
  };
  const pollRoute = () => {
    if (!ROUTE.ok || !hasGM || !ROUTE.base) return Promise.resolve();
    if (ROUTE.pollPromise) return ROUTE.pollPromise;
    ROUTE.pollPromise = (async () => {
      try {
        const a = await gmReq({ url: ROUTE.base + '/connections', method: 'GET', timeout: 4000, headers: routeHeaders(), maxBytes: 4 * 1024 * 1024 });
        if (!a.ok || !a.r || a.r.status !== 200) {
          if (++ROUTE.fails >= 3) { ROUTE.ok = false; stopRoutePolling(); renderSoon(); }
          return;
        }
        const j = readJson(a.r.responseText);
        if (!j || !Array.isArray(j.connections)) return;
        ROUTE.fails = 0;
        buildRouteIndex(j.connections);
        ROUTE.lastPoll = Date.now();
        applyRoutesToDomains();
      } catch {
        if (++ROUTE.fails >= 3) { ROUTE.ok = false; stopRoutePolling(); renderSoon(); }
      } finally { ROUTE.pollPromise = null; }
    })();
    return ROUTE.pollPromise;
  };
  const startRoutePolling = () => {
    if (!ROUTE.ok || ROUTE.timer) return;
    if (uiOpen && !uiHidden && !paused && !document.hidden) pollRoute();
    ROUTE.timer = setInterval(() => { if (ROUTE.ok && uiOpen && !uiHidden && !paused && !document.hidden) pollRoute(); }, CFG.route.pollMs);
  };
  const stopRoutePolling = () => { if (ROUTE.timer) { clearInterval(ROUTE.timer); ROUTE.timer = 0; } };

  // какой IP видят зарубежный и RU-сервис → детект сплит-маршрутизации / VPN-выхода.
  // Запросы идут только по явному действию (настройки/подключение) и кэшируются.
  const ECHO_KEY = '__dsnf3_echo';
  const normEcho = (x) => {
    if (!x || typeof x !== 'object') return null;
    const validIp = (v) => { const s = cleanStr(v, 45); return ip2int(s) !== null || (s.includes(':') && /^[0-9a-f:]{2,45}$/i.test(s)) ? s : ''; };
    const cf = x.cf && typeof x.cf === 'object' ? { ip: validIp(x.cf.ip), loc: cleanStr(x.cf.loc, 8).toUpperCase() } : null;
    const ru = x.ru && typeof x.ru === 'object' ? { ip: validIp(x.ru.ip), loc: cleanStr(x.ru.loc, 8).toUpperCase() } : null;
    return ((cf && (cf.ip || cf.loc)) || (ru && (ru.ip || ru.loc))) ? { cf, ru } : null;
  };
  const loadEchoCache = () => {
    const c = gmGet(ECHO_KEY, null);
    if (c && typeof c === 'object' && c.t && Date.now() - c.t < CFG.echoTtlMs) { const e = normEcho(c.e); if (e) ROUTE.echo = e; }
  };
  let echoBusy = false;
  const echoCheck = async (force) => {
    if (!hasGM || echoBusy) return;
    loadEchoCache();
    if (!force && ROUTE.echo) { renderSoon(); return; }
    echoBusy = true;
    try {
      const out = { cf: null, ru: null };
      await Promise.all([
        (async () => {
          try {
            const t = await gmText(CFG.echo.foreign, 8000, null, 16 * 1024);
            const ip = /^ip=(.*)$/m.exec(t), loc = /^loc=(.*)$/m.exec(t);
            out.cf = { ip: (ip && ip[1].trim()) || '', loc: (loc && loc[1].trim()) || '' };
          } catch {}
        })(),
        (async () => {
          try {
            const j = readJson(await gmText(CFG.echo.ru, 8000, null, 64 * 1024));
            if (j) {
              const loc = (j.country && (j.country.iso || j.country.code)) || (typeof j.country === 'string' ? j.country : '') || '';
              out.ru = { ip: j.ip || '', loc };
            }
          } catch {}
        })(),
      ]);
      const norm = normEcho(out);
      if (norm) { ROUTE.echo = norm; gmSet(ECHO_KEY, { t: Date.now(), e: norm }); }
      renderSoon();
    } finally { echoBusy = false; }
  };
  const echoText = () => {
    const e = ROUTE.echo;
    if (!e || (!e.cf && !e.ru)) return '';
    const f = e.cf ? 'мир видит ' + (e.cf.ip || '?') + (e.cf.loc ? ' (' + e.cf.loc + ')' : '') : '';
    const r = e.ru ? 'RU видит ' + (e.ru.ip || '?') + (e.ru.loc ? ' (' + e.ru.loc + ')' : '') : '';
    const base = 'Выход: ' + [f, r].filter(Boolean).join(' · ');
    if (e.cf && e.ru && e.cf.ip && e.ru.ip && e.cf.ip !== e.ru.ip) return base + ' → сплит-маршрутизация';
    if (e.cf && e.cf.loc && e.cf.loc !== 'RU') return base + ' → через VPN/прокси';
    return base;
  };

  // ────────────────── ГЕО IP (батч-запрос, только когда Clash API не подключён) ──────────────────
  const GEO = new Map(); // ip → { cc, t } (LRU + TTL)
  const geoGet = (ip) => { const e = GEO.get(ip); if (!e) return ''; if (Date.now() - e.t > 24 * 60 * 60 * 1000) { GEO.delete(ip); return ''; } return e.cc; };
  const geoSet = (ip, cc) => { if (GEO.has(ip)) GEO.delete(ip); GEO.set(ip, { cc, t: Date.now() }); while (GEO.size > CFG.limits.geo) { const k = GEO.keys().next().value; GEO.delete(k); } };
  const geoPending = new Set();
  let geoWaiters = [], geoTimer = 0;
  const flushGeo = async () => {
    geoTimer = 0;
    const batch = [...geoPending].slice(0, 100);
    batch.forEach((ip) => geoPending.delete(ip));
    const waiters = geoWaiters; geoWaiters = [];
    if (batch.length) {
      try {
        const a = await gmReq({ url: CFG.geoBatchUrl + '?fields=status,countryCode,query', method: 'POST', timeout: 10000, headers: { 'Content-Type': 'application/json' }, data: JSON.stringify(batch), anonymous: true, maxBytes: 512 * 1024 });
        if (a.ok) {
          const arr = JSON.parse(a.r.responseText);
          if (Array.isArray(arr)) arr.slice(0, 200).forEach((e) => { if (e && ip2int(e.query) !== null) geoSet(e.query, cleanStr(e.countryCode, 2).toUpperCase() || '?'); });
        }
      } catch {}
    }
    waiters.forEach((w) => { try { w(); } catch {} });
    if (geoPending.size && !geoTimer) geoTimer = setTimeout(flushGeo, 150);
  };
  const geoLookup = (ips) => {
    const need = [...new Set(ips || [])].filter((ip) => ip && !geoGet(ip));
    if (!need.length) return Promise.resolve();
    need.forEach((ip) => geoPending.add(ip));
    return new Promise((resolve) => {
      geoWaiters.push(resolve);
      if (geoPending.size >= 80) {
        if (geoTimer) { clearTimeout(geoTimer); geoTimer = 0; }
        flushGeo();
      } else if (!geoTimer) {
        geoTimer = setTimeout(flushGeo, 120);
      }
    });
  };

  // ────────────────── РЕГИОНАЛЬНАЯ ПРОВЕРКА (cheburcheck.ru) ──────────────────
  // Статика: /api/v1/check?target= — реестр + списки CDN-хостеров + ASN.
  // Живая часть: /api/v1/probe/{id} — SSE-поток вердиктов от сканеров
  // в регионах РФ (region/provider/asn у каждого). Вердикты: sni_block /
  // tspu_block / dns_spoofing / cdn_block (16-20КБ) / whitelist / ok.
  const CHB = { busy: false, active: '', parts: 0, online: 0, startedAt: 0, abort: null, cancelled: false };
  const chbQueue = [];

  const CHB_V = {
    sni_block:    { t: 'SNI-блок (DPI)' },
    tspu_block:   { t: 'ТСПУ-блок (IP)' },
    dns_spoofing: { t: 'подмена DNS' },
    cdn_block:    { t: 'CDN-блок (16-20КБ)' },
    whitelist:    { t: 'в белом списке' },
    ok:           { t: 'доступен' },
    uncertain:    { t: 'неясно' },
  };
  const CHB_PRIO = ['tspu_block', 'sni_block', 'dns_spoofing', 'whitelist', 'cdn_block', 'ok', 'uncertain'];

  // кэш cheburcheck: один GM-ключ с LRU (не засоряем хранилище сотнями вечных ключей)
  const CHB_CACHE_KEY = '__dsnf3_chb_cache';
  const chbCacheAll = () => { const a = gmGet(CHB_CACHE_KEY, null); return a && typeof a === 'object' && !Array.isArray(a) ? a : {}; };
  const chbCacheGet = (host, kind) => {
    const a = chbCacheAll();
    const e = Object.prototype.hasOwnProperty.call(a, host) ? a[host] : null;
    if (!e || typeof e !== 'object') return null;
    const x = e[kind];
    return x && typeof x === 'object' && typeof x.t === 'number' ? x : null;
  };
  const chbCacheSet = (host, kind, data) => {
    if (typeof host !== 'string' || !host) return;
    const a = chbCacheAll();
    const e = Object.prototype.hasOwnProperty.call(a, host) && a[host] && typeof a[host] === 'object' ? a[host] : {};
    e[kind] = Object.assign({ t: Date.now() }, data);
    a[host] = e;
    const keys = Object.keys(a);
    if (keys.length > CFG.limits.chbCache) {
      const tOf = (k) => Math.max(asInt(a[k] && a[k].pr && a[k].pr.t, 1e15), asInt(a[k] && a[k].st && a[k].st.t, 1e15));
      keys.sort((x, y) => tOf(x) - tOf(y));
      while (keys.length > CFG.limits.chbCache) delete a[keys.shift()];
    }
    gmSet(CHB_CACHE_KEY, a);
  };
  const chbStatNorm = (x) => {
    if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
    return {
      blocked: !!x.blocked, rkn: cleanStr(x.rkn, 120),
      cdn: Array.isArray(x.cdn) ? x.cdn.slice(0, 4).map((v) => cleanStr(v, 40)).filter(Boolean) : [],
      subnets: asInt(x.subnets, 1e6), org: cleanStr(x.org, 120), loc: cleanStr(x.loc, 120),
    };
  };
  const chbStatFromApi = (j) => chbStatNorm({
    blocked: j.blocked, rkn: j.rkn_domain,
    cdn: j.cdn_providers && typeof j.cdn_providers === 'object' && !Array.isArray(j.cdn_providers) ? Object.keys(j.cdn_providers).slice(0, 4) : [],
    subnets: Array.isArray(j.blocked_subnets) ? j.blocked_subnets.length : 0,
    org: j.geo && typeof j.geo === 'object' ? j.geo.organisation : '',
    loc: j.geo && typeof j.geo === 'object' ? j.geo.location : '',
  });

  // SSE-парсер по спецификации: событие завершается пустой строкой, несколько data:
  // склеиваются через \n; хвост без завершающего перевода строки обрабатывается в final
  const chbDispatch = (pos, sink) => {
    if (!pos.data.length) { pos.ev = null; return; }
    const raw = pos.data.join('\n'); const ev = pos.ev || 'message';
    pos.ev = null; pos.data = [];
    let d = null;
    try { d = JSON.parse(raw); } catch { return; }
    try { sink(ev, d); } catch {}
  };
  const chbCollect = (txt, pos, sink, final) => {
    if (typeof txt === 'string' && txt.length) {
      if (txt.length < pos.last) { pos.last = 0; pos.buf = ''; pos.ev = null; pos.data = []; }
      if (txt.length > pos.last) { pos.buf += txt.slice(pos.last); pos.last = txt.length; }
    }
    if (pos.buf.length > 512 * 1024) { pos.buf = ''; pos.ev = null; pos.data = []; return; } // предохранитель
    let idx;
    while ((idx = pos.buf.indexOf('\n')) !== -1) {
      let line = pos.buf.slice(0, idx); pos.buf = pos.buf.slice(idx + 1);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      if (!line) { chbDispatch(pos, sink); continue; }
      if (line.startsWith(':')) continue;
      const c = line.indexOf(':'); const field = c === -1 ? line : line.slice(0, c);
      let val = c === -1 ? '' : line.slice(c + 1);
      if (val.startsWith(' ')) val = val.slice(1);
      if (field === 'event') pos.ev = val;
      else if (field === 'data' && pos.data.length < 50) pos.data.push(val);
    }
    if (final) {
      let line = pos.buf; pos.buf = '';
      if (line) {
        if (line.endsWith('\r')) line = line.slice(0, -1);
        const c = line.indexOf(':');
        if (line.startsWith('data:')) {
          let val = line.slice(5); if (val.startsWith(' ')) val = val.slice(1);
          if (pos.data.length < 50) pos.data.push(val);
        } else if (c > 0 && line.slice(0, c) === 'event') pos.ev = line.slice(c + 1).trim();
      }
      chbDispatch(pos, sink);
    }
  };

  // голосование как у фронтенда cheburcheck: у каждого сканера берём самый
  // «тяжёлый» вердикт по приоритету, потом считаем голоса
  const chbAgg = (probes) => {
    const counts = {}; const seen = new Set();
    for (const p of Array.isArray(probes) ? probes : []) {
      if (!p || !Array.isArray(p.verdicts) || !p.verdicts.length || seen.has(p.probe_id)) continue; // пустые не голосуют — как у их фронтенда
      seen.add(p.probe_id);
      let sel = 'uncertain';
      for (const v of CHB_PRIO) if (p.verdicts.includes(v)) { sel = v; break; }
      counts[sel] = (counts[sel] || 0) + 1;
    }
    let winner = null;
    for (const v of CHB_PRIO) if (counts[v] && (!winner || counts[v] > counts[winner])) winner = v;
    return { counts, total: seen.size, winner };
  };

  const chbScan = async (host, onPart) => {
    const a = await gmReq({ url: CFG.chb.base + '/api/v1/check?target=' + encodeURIComponent(host), method: 'GET', timeout: 30000, headers: { accept: 'application/json' }, anonymous: true, maxBytes: 1024 * 1024 });
    if (!a.ok) throw new Error('cheburcheck: недоступен');
    const j = readJson(a.r.responseText);
    if (!j) throw new Error('cheburcheck: неверный ответ');
    const stat = chbStatFromApi(j);
    if (!stat) throw new Error('cheburcheck: неверный ответ');
    chbCacheSet(host, 'st', stat);
    if (CHB.cancelled) return { stat, agg: null };
    const id = (typeof j.id === 'string' || typeof j.id === 'number') ? String(j.id).slice(0, 128) : '';
    if (!id) return { stat, agg: null };
    const probes = [];
    const seenIds = new Set();
    const pos = { last: 0, buf: '', ev: null, data: [] };
    let gotBytes = false;
    const onEvent = (ev, d) => {
      if (!d || typeof d !== 'object') return;
      if (ev === 'started') { CHB.online = asInt(d.online_probes, 10000); return; }
      if (ev !== 'result') return;
      const pid = (typeof d.probe_id === 'string' || typeof d.probe_id === 'number') ? String(d.probe_id).slice(0, 80) : '';
      if (!pid || seenIds.has(pid) || probes.length >= CFG.chb.maxProbes) return;
      if (!Array.isArray(d.verdicts) || !d.verdicts.length) return;
      const verdicts = d.verdicts.slice(0, 8).map((v) => cleanStr(v, 30)).filter((v) => Object.prototype.hasOwnProperty.call(CHB_V, v));
      if (!verdicts.length) return;
      seenIds.add(pid); probes.push({ probe_id: pid, verdicts });
      CHB.parts = probes.length;
      onPart({ stat, agg: chbAgg(probes), parts: probes.length, online: CHB.online });
    };
    // SSE-скан: отмена через статус-бар + сторож тишины (сбрасывается на каждом прогрессе)
    const b = await new Promise((resolve) => {
      let handle = null, doneCalled = false, watchdog = 0;
      const done = (v) => { if (doneCalled) return; doneCalled = true; clearTimeout(watchdog); resolve(v); };
      const arm = (ms) => {
        clearTimeout(watchdog);
        watchdog = setTimeout(() => {
          try { if (handle && typeof handle.abort === 'function') handle.abort(); } catch {}
          setTimeout(() => done({ ok: false, aborted: true, idle: true }), 350);
        }, ms);
      };
      arm(CFG.chb.firstByteMs);
      try {
        handle = GM_xmlhttpRequest({
          url: CFG.chb.base + '/api/v1/probe/' + encodeURIComponent(id),
          method: 'GET', timeout: CFG.chb.probeTimeoutMs, anonymous: true,
          headers: { accept: 'text/event-stream' },
          onprogress: (e) => {
            const txt = e && typeof e.responseText === 'string' ? e.responseText : '';
            const anyBytes = (e && typeof e.loaded === 'number' && e.loaded > 0) || txt.length > 0;
            if (anyBytes) { gotBytes = true; arm(CFG.chb.idleMs); }
            if (txt) chbCollect(txt, pos, onEvent, false);
          },
          onload: (r) => {
            const status = r && typeof r.status === 'number' ? r.status : 0;
            const txt = r && typeof r.responseText === 'string' ? r.responseText : '';
            if (status < 200 || status >= 300) return done({ ok: false, aborted: false, status });
            if (txt.length) gotBytes = true;
            chbCollect(txt, pos, onEvent, true);
            done({ ok: true, r, status });
          },
          onerror: () => done({ ok: false, aborted: false }),
          ontimeout: () => done({ ok: false, aborted: false, timeout: true }),
          onabort: () => done({ ok: false, aborted: true }),
        });
      } catch (err) { done({ ok: false, aborted: false }); }
      CHB.abort = () => {
        try { if (handle && typeof handle.abort === 'function') handle.abort(); } catch {}
        setTimeout(() => done({ ok: false, aborted: true }), 350);
      };
    });
    CHB.abort = null;
    if (!b.ok && !probes.length && !CHB.cancelled) {
      const e = new Error(b.status ? ('cheburcheck: HTTP ' + b.status) : (gotBytes ? 'cheburcheck: скан не удался' : 'cheburcheck: поток скана молчит (сервис перегружен?)'));
      if (b.status === 404 || b.status === 429) e.noRetry = true;
      throw e;
    }
    const agg = chbAgg(probes);
    if (agg.total) chbCacheSet(host, 'pr', { c: agg.counts, n: agg.total, w: agg.winner });
    return { stat, agg, parts: probes.length };
  };

  const chbPump = async () => {
    if (CHB.busy) return;
    const host = chbQueue.shift();
    if (!host || !hasGM) return;
    CHB.busy = true; CHB.active = host; CHB.parts = 0; CHB.online = 0; CHB.startedAt = Date.now(); CHB.cancelled = false;
    const tick = setInterval(() => { if (CHB.busy) renderSoon(); }, 1000); // живой таймер в статус-баре (чистится в finally)
    const st = info.get(host) || {}; info.set(host, st);
    st.chbBusy = true; delete st.regErr; renderSoon();
    try {
      const pc = chbCacheGet(host, 'pr');
      const sc = chbCacheGet(host, 'st');
      if (sc && Date.now() - sc.t < CFG.chb.staticTtlMs) { const s = chbStatNorm(sc); if (s) st.regStatic = s; }
      if (pc && Date.now() - pc.t < CFG.chb.probeTtlMs && asInt(pc.n, 1e6) > 0) {
        st.reg = { counts: sanitizeCounts(pc.c), total: asInt(pc.n, 1e6), winner: cleanStr(pc.w, 30) || null, cached: true }; // свежий кэш — не дёргаем сканеры
      } else {
        let res = null, failMsg = '';
        for (let attempt = 1; attempt <= 2 && !CHB.cancelled; attempt++) {
          try {
            res = await chbScan(host, ({ stat, agg }) => {
              st.regStatic = stat;
              if (agg && agg.total) { st.reg = agg; renderSoon(); }
            });
            if (res.agg && res.agg.total) break;
            failMsg = 'сканеры не ответили';
          } catch (err) {
            if (CHB.cancelled) break;
            failMsg = cleanStr(String((err && err.message) || err || 'ошибка скана'), 160);
            if (err && err.noRetry) break;
          }
          if (attempt < 2 && !CHB.cancelled) { st.regErr = failMsg + ' — пробую ещё раз…'; renderSoon(); }
        }
        st.regStatic = res && res.stat ? res.stat : st.regStatic;
        if (res && res.agg && res.agg.total) {
          st.reg = res.agg;
        } else if (!CHB.cancelled) {
          const old = chbCacheGet(host, 'pr');
          if (old && asInt(old.n, 1e6) > 0) {
            st.reg = { counts: sanitizeCounts(old.c), total: asInt(old.n, 1e6), winner: cleanStr(old.w, 30) || null, cached: true };
          } else {
            st.regErr = failMsg;
            if (showResultFn) showResultFn('Регион-чек ' + host + ': ' + failMsg + ' — сервис перегружен, попробуйте позже');
            setTimeout(() => { delete st.regErr; renderSoon(); }, 12000);
          }
        }
      }
      if (st.reg || st.regStatic) scheduleSave();
    } catch (e) {
      if (!CHB.cancelled) { // при отмене не пугаем пользователя ошибкой
        const old = chbCacheGet(host, 'pr');
        if (old && asInt(old.n, 1e6) > 0) st.reg = { counts: sanitizeCounts(old.c), total: asInt(old.n, 1e6), winner: cleanStr(old.w, 30) || null, cached: true };
        else st.regErr = cleanStr(String((e && e.message) || e || 'ошибка региональной проверки'), 160);
        setTimeout(() => { delete st.regErr; renderSoon(); }, 10000);
      }
    } finally {
      clearInterval(tick);
      st.chbBusy = false; CHB.busy = false; CHB.active = ''; renderSoon();
      if (chbQueue.length && !CHB.cancelled) chbPump();
    }
  };

  const cancelChb = () => {
    CHB.cancelled = true;
    chbQueue.length = 0;
    try { if (CHB.abort) CHB.abort(); } catch {}
    if (!CHB.busy) CHB.active = '';
    renderSoon();
  };
  const enqueueChb = (host) => {
    if (typeof host !== 'string' || !host.includes('.')) return 'bad';
    if (CHB.active === host || chbQueue.includes(host)) return 'dup';
    if (chbQueue.length >= CFG.limits.chbQueue) return 'full';
    CHB.cancelled = false;
    chbQueue.push(host); return 'ok';
  };

  const chbTag = (st) => {
    if (st.chbBusy) return 'Регион-чек: сканирую… ' + Math.max(0, Math.round((Date.now() - CHB.startedAt) / 1000)) + 'с' + (CHB.parts ? ' · ' + CHB.parts + (CHB.online ? '/' + CHB.online : '') + ' сканеров' : '');
    if (st.regErr) return 'Регион-чек: ' + cleanStr(st.regErr, 160);
    if (!st.reg || !st.reg.total) return '';
    const a = st.reg; const counts = a.counts && typeof a.counts === 'object' ? a.counts : {};
    const total = asInt(a.total, 1e6);
    const w = a.winner && Object.prototype.hasOwnProperty.call(CHB_V, a.winner) ? CHB_V[a.winner] : null;
    const blockVotes = asInt(counts.tspu_block, 1e6) + asInt(counts.sni_block, 1e6) + asInt(counts.dns_spoofing, 1e6) + asInt(counts.cdn_block, 1e6);
    const partialBlock = a.winner === 'ok' && blockVotes >= 3 && total > 0 && (blockVotes / total) >= 0.2;
    const top = CHB_PRIO.filter((v) => asInt(counts[v], 1e6)).slice(0, 4).map((v) => CHB_V[v].t + ' ' + asInt(counts[v], 1e6)).join(', ');
    let s = 'Регионы РФ: ' + (partialBlock ? 'частично блокируется' : (w ? w.t : 'неясно')) + ' (' + top + ') · ' + total + ' сканеров' + (a.cached ? ' · кэш' : '');
    const rs = st.regStatic;
    if (rs && typeof rs === 'object') {
      if (rs.blocked) s += ' · в списках cheburcheck';
      const cdn = Array.isArray(rs.cdn) ? rs.cdn.slice(0, 4).map((v) => cleanStr(v, 40)).filter(Boolean) : [];
      if (cdn.length) s += ' · хостинг: ' + cdn.join(', ');
      else if (rs.loc) s += ' · хостинг: ' + cleanStr(rs.loc, 120);
    }
    return s;
  };

  // ────────────────── ПОДТВЕРЖДЕНИЕ TSPU 16-20 ИСХОДЯЩИМ POST (методика hyperion-cs/dpi-checkers) ──────────────────
  // ТСПУ считает байты соединения в ОБЕ стороны: живой хост + POST 64КБ, который
  // обрезается по таймауту без ответа = детерминированный вердикт «заморозки»,
  // не зависящий от размера страницы сайта.
  let POST_BODY = null;
  const getPostBody = () => {
    if (!POST_BODY) {
      const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
      let s = '';
      for (let i = 0; i < 68 * 1024; i++) s += chars[(Math.random() * chars.length) | 0];
      POST_BODY = s;
    }
    return POST_BODY;
  };
  const probePost16 = (url) => new Promise((res) => {
    let t0 = performance.now(), done = false, ctrl = null, guard = 0;
    const finish = (o) => { if (done) return; done = true; clearTimeout(guard); res(Object.assign({ ms: performance.now() - t0 }, o)); };
    guard = setTimeout(() => {
      finish({ kind: 'timeout' });
      try { if (ctrl && typeof ctrl.abort === 'function') ctrl.abort(); } catch {}
    }, CFG.post16TimeoutMs + 1500);
    try {
      ctrl = GM_xmlhttpRequest({
        url: url + (url.includes('?') ? '&' : '?') + '_dpich=' + Math.floor(Math.random() * 1e9),
        method: 'POST', timeout: CFG.post16TimeoutMs, anonymous: true,
        headers: { 'Content-Type': 'text/plain' },
        data: getPostBody(),
        onload: (r) => finish({ kind: 'ok', status: r.status }),
        onerror: () => finish({ kind: 'err' }),
        ontimeout: () => finish({ kind: 'timeout' }),
        onabort: () => finish({ kind: 'abort' }),
      });
    } catch (e) { finish({ kind: 'err' }); }
  });

  // ────────────────── TSPU-ТЕСТ ПРОВАЙДЕРА (по suite.json hyperion-cs/dpi-checkers) ──────────────────
  const TSPU = { busy: false, last: '' };
  const runTspuTest = async () => {
    if (!hasGM || TSPU.busy) return;
    TSPU.busy = true;
    statusMsg = 'Проверка доступности зарубежных хостингов: отправляем 64 КБ данных на 5 популярных хостингов (Cloudflare, AWS, Fastly…), смотрим, где обрыв…'; renderSoon();
    try {
      const res = await Promise.all(CFG.tspu.hosts.map(async ({ p, h }) => {
        const alive = await probeUrl('https://' + h + '/', 'HEAD');
        if (alive.kind !== 'ok') return { p, st: 'dead', code: 0 };
        const post = await probePost16('https://' + h + '/');
        return { p, st: (post.kind === 'timeout' || post.kind === 'abort') ? 'cut' : 'ok', code: post.status || 0 };
      }));
      const cut = res.filter((r) => r.st === 'cut').map((r) => r.p);
      const aliveN = res.filter((r) => r.st !== 'dead').length;
      // детализация по каждой подсети — показывается в тултипе статус-бара и кнопки
      TSPU.last = 'детализация: ' + res.map((r) => r.p + ' — ' + (r.st === 'cut' ? 'ОБРЕЗАН (заморозка)' : r.st === 'dead' ? 'недоступен' : ('прошёл' + (r.code ? ' (HTTP ' + r.code + ')' : '')))).join('; ');
      let msg;
      const okList = res.filter((r) => r.st === 'ok').map((r) => r.p);
      if (aliveN === 0) {
        msg = 'Проверка доступности хостингов: ни один из 5 зарубежных хостингов не ответил — проверьте свою сеть и VPN. ' + TSPU.last;
      } else if (cut.length >= 2) {
        msg = 'Доступность зарубежных хостингов: НЕДОСТУПНЫ ПОЛНОСТЬЮ (обрыв после ~16-20 КБ): ' + cut.join(', ') + '. Сайты, хостящиеся на них, будут открываться не полностью: текст есть, а картинки, файлы и видео не догружаются. Решение: добавить такие сайты в VPN/прокси-лист роутера. Доступны: ' + (okList.join(', ') || 'никакие') + '. ' + TSPU.last;
      } else if (cut.length === 1) {
        msg = 'Доступность зарубежных хостингов: ' + cut[0] + ' отвечает на запросы, но передача данных обрывается после ~16-20 КБ — «заморозка» действует на эту подсеть. Сайты, хостящиеся на ' + cut[0] + ', будут открываться не полностью. Доступны: ' + (okList.join(', ') || 'никакие') + '. Повторите тест — результат должен повториться (если нет — хост просто был медленным в тот момент). ' + TSPU.last;
      } else {
        msg = 'Доступность зарубежных хостингов: все ' + aliveN + ' проверенных хостингов доступны, обрывов передачи нет — «заморозка» у вашего провайдера не применяется. ' + TSPU.last;
      }
      statusMsg = ''; // результат — в карточке, не в статус-строке
      if (showResultFn) showResultFn(msg);
    } finally {
      TSPU.busy = false;
      renderSoon();
    }
  };

  // ────────────────── DNS-OVER-HTTPS (узнать IP домена + NXDOMAIN + AAAA SSRF) ──────────────────
  const dohQuery = async (host) => {
    let nxdomain = false, hasPrivateV6 = false;
    for (const base of CFG.doh) {
      try {
        const hdr = base.includes('cloudflare') ? { accept: 'application/dns-json' } : {};
        const txt = await gmText(base + '?name=' + encodeURIComponent(host) + '&type=A', 8000, hdr, 128 * 1024);
        const j = readJson(txt);
        if (!j) continue;
        if (j.Status === 3) { nxdomain = true; return { ips: [], nxdomain: true, hasPrivateV6: false }; }
        const ans = Array.isArray(j.Answer)
          ? j.Answer.slice(0, 20).filter((a) => a && a.type === 1 && ip2int(a.data) !== null).map((a) => String(a.data))
          : [];
        if (ans.length) return { ips: [...new Set(ans)], nxdomain: false, hasPrivateV6: false };
        // Нет A-записей — проверяем AAAA для защиты от IPv6 SSRF
        try {
          const t6 = await gmText(base + '?name=' + encodeURIComponent(host) + '&type=AAAA', 5000, hdr, 64 * 1024);
          const j6 = readJson(t6);
          if (j6 && j6.Status === 3) return { ips: [], nxdomain: true, hasPrivateV6: false };
          if (j6 && Array.isArray(j6.Answer)) {
            const v6 = j6.Answer.slice(0, 20).filter((a) => a && a.type === 28 && typeof a.data === 'string').map((a) => a.data.trim());
            if (v6.some(isPrivateHost)) { hasPrivateV6 = true; return { ips: [], nxdomain: false, hasPrivateV6: true }; }
          }
        } catch {}
        return { ips: [], nxdomain: false, hasPrivateV6 };
      } catch {}
    }
    return { ips: [], nxdomain, hasPrivateV6 };
  };

  // ────────────────── ЖИВЫЕ ПРОБЫ ──────────────────
  // Возвращает {kind:'ok'|'ok_cap'|'err'|'timeout'|'abort', status, loaded, ms, sustained, silentMs, resp, respLen, finalUrl}
  const probeUrl = (url, method) => new Promise((res) => {
    let loaded = 0, t0 = 0, done = false, ctrl = null, guard = 0, hitMax = false;
    let anchorB = -1, anchorT = 0, lastBumpT = 0;
    t0 = performance.now(); lastBumpT = t0;
    const finish = (o) => {
      if (done) return; done = true;
      clearTimeout(guard);
      let sustained = null;
      if (anchorB >= 0) {
        const dt = (performance.now() - anchorT) / 1000;
        if (dt >= 0.5 && loaded > anchorB) sustained = (loaded - anchorB) / dt;
      }
      res(Object.assign({ loaded, ms: performance.now() - t0, sustained, silentMs: performance.now() - lastBumpT }, o));
    };
    guard = setTimeout(() => {
      finish({ kind: 'timeout' });
      try { if (ctrl && typeof ctrl.abort === 'function') ctrl.abort(); } catch {}
    }, CFG.probeTimeoutMs + 1500);
    try {
      ctrl = GM_xmlhttpRequest({
        url, method: method || 'GET', timeout: CFG.probeTimeoutMs, anonymous: true,
        onprogress: (e) => {
          if (e && e.loaded > loaded) {
            loaded = e.loaded; lastBumpT = performance.now();
            if (anchorB < 0 && loaded >= CFG.slowSkipBytes) { anchorB = loaded; anchorT = lastBumpT; }
            if (loaded >= CFG.probeMaxBody && ctrl && !hitMax) {
              hitMax = true;
              try { if (typeof ctrl.abort === 'function') ctrl.abort(); } catch {}
            }
          }
        },
        onload: (r) => {
          const full = (r && typeof r.responseText === 'string') ? r.responseText : '';
          finish({ kind: 'ok', status: r.status, resp: full.slice(0, 4000), respLen: full.length, finalUrl: (r && typeof r.finalUrl === 'string') ? r.finalUrl : '' });
        },
        onerror: (e) => finish({ kind: 'err', err: String((e && e.error) || '') }),
        ontimeout: () => finish({ kind: 'timeout' }),
        onabort: () => finish({ kind: hitMax ? 'ok_cap' : 'abort' }),
      });
    } catch (e) { finish({ kind: 'err', err: String(e) }); }
  });

  const isProbeOk = (p) => !!(p && (p.kind === 'ok' || p.kind === 'ok_cap'));
  const STUB_HOST_RE = /(?:^|\.)(?:warning\.rt\.ru|zapret-info\.|rkn\.|blocked\.|block\.|stub\.)/i;
  const STUB_BODY_RE = /(?:ограничен доступ|заблокирова|запрещ[её]н|роскомнадзор|roskomnadzor|blocked by (?:rkn|roskomnadzor))/i;
  const isStubResponse = (p, host) => {
    if (!p || p.kind !== 'ok') return false;
    if (p.finalUrl) {
      try {
        const fh = new URL(p.finalUrl).hostname.toLowerCase();
        if (fh && fh !== host && getRoot(fh) !== getRoot(host) && STUB_HOST_RE.test(fh)) return true;
      } catch {}
    }
    const len = typeof p.respLen === 'number' ? p.respLen : (p.resp ? p.resp.length : 0);
    return p.status === 200 && p.resp && len < 15000 && STUB_BODY_RE.test(p.resp.slice(0, 3000));
  };

  // сетевой вердикт → бейдж {текст, цвет}; 'reg'/'regip' — только реестр без живой пробы
  const KIND_META = {
    ok:       { t: 'OK',           c: '#3fb950' },
    dpi:      { t: 'DPI',          c: '#f85149' },
    ip:       { t: 'IP',           c: '#f85149' },
    partial:  { t: '16-20КБ',      c: '#d29922' },
    stub:     { t: 'стаб-страница', c: '#d29922' },
    geo451:   { t: 'геоблок 451',  c: '#d29922' },
    tear:     { t: 'обрыв',        c: '#d29922' },
    slow:     { t: 'медленно',     c: '#d29922' },
    reg:      { t: 'в реестре',    c: '#a371f7' },
    regip:    { t: 'IP-реестр',    c: '#a371f7' },
    nxdomain: { t: 'нет DNS',      c: '#8b949e' },
    skip:     { t: 'пропущено',    c: '#8b949e' },
  };
  const classify = (p1, p2, regDom, regIp, ips, doh) => {
    if (doh && doh.nxdomain) return { blocked: false, primary: 'nxdomain', tag: 'домен не существует (NXDOMAIN)' };
    if (!p1 && !p2) return { blocked: false, primary: 'skip', tag: 'нет данных живой пробы' };
    const parts = [];
    if (regDom) parts.push({ k: 'reg', b: false, reg: true, t: 'домен в реестре блокировок' });
    if (regIp) {
      const hit = (ips || []).filter(ipInReg).slice(0, 2).join(', ');
      parts.push({ k: 'regip', b: false, reg: true, t: 'IP-подсеть в реестре' + (hit ? ' (' + hit + ')' : '') });
    }
    const okP1 = isProbeOk(p1);
    const okP2 = isProbeOk(p2);
    const maxLoaded = Math.max(p1 ? p1.loaded : 0, p2 ? p2.loaded : 0);
    const kb = (n) => Math.round(n / 1024);
    const rate = (p) => (p && p.sustained !== null ? ' · ~' + Math.round(p.sustained / 1024) + 'КБ/с' : '');
    if (okP1) {
      if (p1.kind === 'ok' && p1.status === 451) {
        parts.push({ k: 'geo451', b: true, t: 'доступ ограничен сайтом (HTTP 451)' });
      } else {
        if (p1.sustained !== null && p1.sustained < CFG.slowBytesPerSec && p1.loaded >= CFG.slowMinBytes) {
          parts.push({ k: 'slow', b: true, t: 'замедление (~' + Math.round(p1.sustained / 1024) + 'КБ/с устойчиво)' });
        }
        parts.push({ k: 'ok', b: false, t: (p1.kind === 'ok' ? 'доступен (HTTP ' + p1.status + ')' : 'доступен') + rate(p1) });
      }
    } else if (p1 && p1.kind === 'timeout' && p1.loaded > 0) {
      // байты шли по HTTPS, но за таймаут не докачались: проверяем ДО okP2, т.к. TLS уже прошёл
      if (p1.silentMs > CFG.stallSilentMs) {
        parts.push({ k: 'partial', b: true, t: 'встало после ~' + kb(p1.loaded) + 'КБ — частичная блокировка/обрыв' });
      } else {
        parts.push({ k: 'slow', b: true, t: 'очень медленно: ' + kb(p1.loaded) + 'КБ за ' + Math.round(p1.ms / 1000) + 'с' + rate(p1) });
      }
    } else if (maxLoaded >= CFG.partialMin && maxLoaded <= CFG.partialMax && ((p1 && p1.kind === 'err') || (p2 && p2.kind === 'err'))) {
      parts.push({ k: 'partial', b: true, t: 'обрыв после ~' + kb(maxLoaded) + 'КБ — частичная блокировка (16-20КБ)' });
    } else if (maxLoaded > CFG.partialMax && ((p1 && p1.kind === 'err') || (p2 && p2.kind === 'err'))) {
      parts.push({ k: 'tear', b: true, t: 'обрыв после ' + kb(maxLoaded) + 'КБ' + rate(p1 || p2) });
    } else if (okP2) {
      parts.push({ k: 'dpi', b: true, t: 'HTTPS не отвечает/сброшен, HTTP отвечает — похоже на DPI по SNI (или нет TLS)' + rate(p2) });
    } else if (p1 && p1.kind === 'timeout' && (!p2 || p2.kind === 'timeout')) {
      parts.push({ k: 'ip', b: true, t: 'нет ответа (0 байт) — похоже на полную блокировку по IP' });
    } else if (p1 && p1.kind === 'abort' && (!p2 || p2.kind === 'abort')) {
      parts.push({ k: 'tear', b: true, t: 'запрос прерван (0 байт)' });
    } else {
      parts.push({ k: 'dpi', b: true, t: 'сброс соединения — похоже на DPI' });
    }
    // первичный сетевой вердикт приоритетнее «сервисных» пометок реестра
    const NET_ORDER = ['dpi', 'ip', 'partial', 'geo451', 'tear', 'slow', 'ok'];
    const net = parts.map((p) => p.k).find((k) => NET_ORDER.includes(k));
    const primary = net || parts.map((p) => p.k).find((k) => k === 'reg' || k === 'regip') || 'reg';
    return { blocked: parts.some((p) => p.b), primary, tag: parts.map((p) => p.t).join(' · ') };
  };

  const checking = new Set(); // защита от параллельной проверки одного и того же домена
  const checkDomain = async (host) => {
    if (paused || checking.has(host) || typeof host !== 'string' || !host.includes('.')) return;
    checking.add(host);
    let st = info.get(host);
    if (!st) { st = {}; info.set(host, st); }
    st.busy = true; delete st.err; renderSoon();
    try {
      const regDom = domInReg(host);
      const skip = (tag) => { st.status = { blocked: false, primary: 'skip', tag }; };
      if (isPrivateHost(host)) { skip('пропущено: локальное/служебное имя'); return; }
      const doh = hasGM ? await dohQuery(host) : { ips: [], nxdomain: false, hasPrivateV6: false };
      if (doh.nxdomain) { st.ips = []; st.ms = null; st.status = classify(null, null, regDom, false, [], doh); return; }
      const ips = doh.ips || [];
      // SSRF-защита (IPv4 + IPv6 AAAA): если домен резолвится в локальную/приватную сеть — не шлём живые пробы
      if (doh.hasPrivateV6 || ips.some(isPrivateHost)) { skip('пропущено: домен указывает на локальный/приватный IP'); return; }
      // Гео IP запускаем параллельно с живой пробой (и только без Clash API) — не тормозим старт пробы на 120мс
      const geoP = !ROUTE.ok ? geoLookup(ips) : null;
      st.ips = ips;
      st.ms = null;
      const regIp = ips.some(ipInReg);
      const p1 = hasGM ? await probeUrl('https://' + host + '/') : null;
      let p2 = null;
      // HTTP-пробу шлём только если по HTTPS не пришло ни байта (иначе TLS уже прошёл — лишний HTTP ломает вердикт 16-20КБ)
      if (p1 && !isProbeOk(p1) && p1.loaded === 0) p2 = await probeUrl('http://' + host + '/');
      if (geoP) await geoP;
      st.geo = !ROUTE.ok ? (ips.map((ip) => geoGet(ip)).find((c) => c) || '') : '';
      st.status = classify(p1, p2, regDom, regIp, ips, doh);
      if (p1) st.ms = Math.round(p1.ms);
      // заглушка провайдера: маленький 200-ответ с маркерами блокировки ИЛИ редирект на домен заглушки
      if (isStubResponse(p1, host) || (!isProbeOk(p1) && isStubResponse(p2, host))) {
        st.status.primary = 'stub';
        st.status.blocked = true;
        st.status.tag += ' · провайдер отдаёт заглушку вместо сайта';
      }
      // маршрут точно: наша проба сама создала соединение на роутере — читаем /connections
      if (ROUTE.ok && !paused) {
        await new Promise((r) => setTimeout(r, Math.min(CFG.route.probeDelayMs, 400)));
        await pollRoute();
        const rt = matchRoute(host, ips);
        if (rt) { st.route = rt; st.routeT = Date.now(); }
      }
      // маршрут косвенно (Clash API не подключён): реестр+проба, затем латентность RU-целей
      if (!st.route && p1) {
        const okHttps = isProbeOk(p1);
        if (regDom && okHttps) {
          st.route = { direct: false, via: 'прокси (косвенно: в реестре, но доступен)', rule: '', inferred: true };
        } else if (regDom) {
          st.route = { direct: true, via: 'напрямую (косвенно: в реестре и блокируется)', rule: '', inferred: true };
        } else if (st.geo === 'RU' && okHttps) {
          if (p1.ms > CFG.ruFarMs) st.route = { direct: false, via: 'похоже прокси (RU-сервер, но ' + Math.round(p1.ms) + 'мс — как из-за границы)', rule: '', inferred: true };
          else if (p1.ms < CFG.ruDirectMs) st.route = { direct: true, via: 'похоже напрямую (RU-сервер, ' + Math.round(p1.ms) + 'мс — локально быстро)', rule: '', inferred: true };
        }
        if (st.route) st.routeT = Date.now();
      }
    } catch (e) {
      st.err = 'ошибка проверки';
    } finally { checking.delete(host); st.busy = false; scheduleSave(); renderSoon(); }
  };

  // ────────────────── ОЧЕРЕДЬ ПРОВЕРОК ──────────────────
  const queue = [];
  const queued = new Set();
  let running = false, stopReq = false, preparing = false;
  const clearQueue = () => { queue.length = 0; queued.clear(); };
  const pushQueue = (h) => {
    if (typeof h !== 'string' || !h || queued.has(h) || checking.has(h)) return false;
    if (queue.length >= CFG.limits.queue) return false;
    queue.push(h); queued.add(h); return true;
  };
  const runChecks = async () => {
    if (running || paused) return;
    running = true; stopReq = false; renderSoon();
    const worker = async () => {
      while (queue.length && !stopReq && !paused) {
        const h = queue.shift(); queued.delete(h);
        try { await checkDomain(h); } catch {}
        renderSoon();
      }
    };
    const n = Math.max(1, Math.min(CFG.probeConcurrency, queue.length || 1));
    await Promise.all(Array.from({ length: n }, worker));
    if (stopReq) clearQueue();
    running = false; renderSoon();
  };
  const checkAll = async () => {
    if (running || preparing) { stopReq = true; clearQueue(); renderSoon(); return; }
    if (paused) { statusMsg = 'Сбор на паузе — нажмите «Продолжить» для проверки'; renderSoon(); setTimeout(() => { if (statusMsg === 'Сбор на паузе — нажмите «Продолжить» для проверки') { statusMsg = ''; renderSoon(); } }, 3000); return; }
    if (!hasGM) { statusMsg = 'Проверка недоступна: нужен Tampermonkey/Violentmonkey (GM_xmlhttpRequest)'; renderSoon(); return; }
    preparing = true; stopReq = false; renderSoon();
    try {
      if (!REG.dom || REG.domCount === 0) {
        statusMsg = '⏳ Загружаю списки реестра (первый раз ~10-20 МБ, кэш 12 ч)…'; renderSoon();
        await loadLists(false);
        statusMsg = ''; renderSoon();
      }
      if (stopReq || paused) return;
      // контрольные точки: известные незаблокированные RU-сервисы (методика MayersScott/rkn-block-checker) —
      // предупреждаем только если не ответили ≥2 из 3 (один gosuslugi.ru часто недоступен при зарубежном VPN)
      const now = Date.now();
      if (!SANITY.t || now - SANITY.t > CFG.sanity.ttl) {
        statusMsg = 'Контрольные точки: проверяю ' + CFG.sanity.hosts.join(', ') + '…'; renderSoon();
        const res = await Promise.all(CFG.sanity.hosts.map(async (h) => {
          const p = await probeUrl('https://' + h + '/');
          return { h, ok: isProbeOk(p) };
        }));
        SANITY.t = now;
        SANITY.ok = res.filter((r) => r.ok).map((r) => r.h);
        SANITY.fail = res.filter((r) => !r.ok).map((r) => r.h);
        statusMsg = ''; renderSoon();
      }
      if (stopReq || paused) return;
      if (SANITY.fail && SANITY.fail.length >= 2) {
        if (showResultFn) showResultFn('Контрольные точки недоступны (' + SANITY.fail.join(', ') + ') — проверка всё равно пройдёт, но результаты могут быть недостоверны. Проверьте свою сеть и VPN.');
        renderSoon();
      }
      // «Проверить» проверяет только реально загруженные домены (net), а не ссылки из DOM;
      // отдельный домен по клику в строке проверяется явно.
      let added = 0;
      for (const [h, rec] of domains) {
        if (!rec || !rec.net) continue;
        const s = info.get(h);
        if (s && (s.status || checking.has(h))) continue;
        if (pushQueue(h)) added++;
        if (queue.length >= CFG.limits.queue) break;
      }
      if (!added && !queue.length && !checking.size) {
        statusMsg = 'Нет новых доменов с реальным трафиком для проверки'; renderSoon();
        setTimeout(() => { if (statusMsg === 'Нет новых доменов с реальным трафиком для проверки') { statusMsg = ''; renderSoon(); } }, 3000);
        return;
      }
    } finally {
      preparing = false;
      renderSoon();
    }
    await runChecks();
  };

  // ────────────────── СПИСОК ДЛЯ КОПИРОВАНИЯ ──────────────────
  const getListText = () => {
    const arr = [...domains.keys()].filter((h) => { const rec = domains.get(h); return !linkOnly || (rec && rec.net); });
    const list = rootOnly ? [...new Set(arr.map(getRoot))] : arr;
    return list.sort((a, b) => getRoot(a).localeCompare(getRoot(b)) || a.localeCompare(b)).join('\n');
  };

  // ────────────────── ОЧИСТКА ПО ИГНОРУ/РЕЖИМУ ССЫЛОК ──────────────────
  const purgeIgnored = () => {
    let removed = 0;
    for (const h of [...domains.keys()]) {
      if (ignoreMatch(h, IGNORE.arr)) { domains.delete(h); info.delete(h); removed++; }
    }
    renderSoon();
    return removed;
  };
  const purgeLinkMode = () => {
    if (LINKMODE === 'all') return;
    for (const h of [...domains.keys()]) {
      const rec = domains.get(h);
      if (rec && !rec.net && (LINKMODE === 'off' || (LINKMODE === 'internal' && getRoot(h) !== getRoot(location.hostname)))) { domains.delete(h); info.delete(h); }
    }
    renderSoon();
  };

  // ────────────────── UI (только в верхнем фрейме) ──────────────────
  const initUI = () => {
    if (uiInited) return;
    if (!document.documentElement || (typeof HTMLElement === 'function' && !(document.documentElement instanceof HTMLElement))) return;
    uiInited = true;
    let isOpen = false;
    try { isOpen = sessionStorage.getItem(SOPEN) === '1'; } catch {}
    uiOpen = isOpen; uiHidden = false;
    const setOpen = (v) => { uiOpen = !!v; try { v ? sessionStorage.setItem(SOPEN, '1') : sessionStorage.removeItem(SOPEN); } catch {} };
    let viewFilter = 'all'; // 'all' | 'bad' | 'ok'
    let showHelp = false;

    // Закрытый Shadow DOM: страница не видит и не может нажимать кнопки панели,
    // читать статусы, маршруты, echo-IP и секрет Clash API.
    uiHost = document.createElement('div');
    uiHost.id = '__dsnf3_ui_' + randHex(6);
    try { uiHost.style.cssText = 'all: initial;'; } catch {}
    uiShadow = uiHost.attachShadow ? uiHost.attachShadow({ mode: 'closed' }) : uiHost;
    const root = uiShadow;
    const keyframesCss = '@keyframes __dsnf3_pulse { 0%,100% { opacity: 1 } 50% { opacity: .35 } } '
      + '@media (pointer: coarse) { input, select, textarea { font-size: 16px !important; } }';
    const addKeyframes = () => {
      try {
        if (typeof CSSStyleSheet === 'function' && root && 'adoptedStyleSheets' in root) {
          const sheet = new CSSStyleSheet();
          sheet.replaceSync(keyframesCss); // constructable stylesheet не блокируется CSP сайта
          root.adoptedStyleSheets = [sheet];
          return;
        }
      } catch {}
      try { const st = document.createElement('style'); st.textContent = keyframesCss; root.append(st); } catch {}
    };
    addKeyframes();
    loadEchoCache();

    scanSheets();
    setTimeout(scanSheets, 2000); setTimeout(scanSheets, 8000); // CSS догружаются позже

    // ── Liquid Glass: тема (auto/dark/light), монохромные SVG-иконки вместо эмодзи ──
    const THEME_KEY = '__dsnf3_theme';
    let theme = (() => { try { return gmGet(THEME_KEY, 'auto'); } catch { return 'auto'; } })();
    let blurOK = true;
    try { blurOK = window.CSS && CSS.supports && (CSS.supports('backdrop-filter', 'blur(1px)') || CSS.supports('-webkit-backdrop-filter', 'blur(1px)')); } catch { blurOK = false; }
    const isLight = () => theme === 'light' || (theme === 'auto' && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);

    const ICONS = {
      globe: 'M8 2.6a5.4 5.4 0 1 1 0 10.8 5.4 5.4 0 0 1 0-10.8Zm-5.4 5.4h10.8M8 2.6c2 1.6 2 9.2 0 10.8M8 2.6c-2 1.6-2 9.2 0 10.8',
      copy: 'M10.5 3.5h-5a1 1 0 0 0-1 1v6m1 1h5.5a1 1 0 0 0 1-1v-6a1 1 0 0 0-1-1M2.5 5.5h5a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1Z',
      refresh: 'M13.3 6.7A5.6 5.6 0 1 0 13.9 9M13.6 2.6v3.4h-3.4',
      gear: 'M8 5.9A2.1 2.1 0 1 0 8 10.1 2.1 2.1 0 0 0 8 5.9ZM8 1.6v2M8 12.4v2M1.6 8h2M12.4 8h2M3.5 3.5l1.4 1.4M11.1 11.1l1.4 1.4M12.5 3.5l-1.4 1.4M4.9 11.1l-1.4 1.4',
      trash: 'M2.5 4.2h11M6.2 4.2V2.8h3.6v1.4M3.9 4.2l.5 8.4a1 1 0 0 0 1 .9h5.2a1 1 0 0 0 1-.9l.5-8.4M6.4 7v4m3.2-4v4',
      minus: 'M3.5 8h9',
      grip: 'M5.7 3.6v.01M5.7 6.5v.01M5.7 9.4v.01M5.7 12.3v.01M10.3 3.6v.01M10.3 6.5v.01M10.3 9.4v.01M10.3 12.3v.01',
      theme: 'M8 2.75A5.25 5.25 0 1 1 8 13.25 5.25 5.25 0 0 1 8 2.75Z|M8 2.75a5.25 5.25 0 0 1 0 10.5Z',
    };
    const svgIcon = (name, size) => {
      const NS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(NS, 'svg');
      svg.setAttribute('viewBox', '0 0 16 16');
      svg.setAttribute('width', size || 14); svg.setAttribute('height', size || 14);
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.4');
      svg.setAttribute('stroke-linecap', 'round');
      svg.style.display = 'block';
      svg.style.flex = '0 0 auto';
      for (const d of (ICONS[name] || '').split('|')) {
        const p = document.createElementNS(NS, 'path');
        p.setAttribute('d', d);
        if (name === 'theme' && d.indexOf('M8 2.75a5.25') === 0) { p.setAttribute('fill', 'currentColor'); p.setAttribute('stroke', 'none'); }
        svg.append(p);
      }
      return svg;
    };

    const mkBtn = (label, hint, icon) => {
      const b = document.createElement('button');
      if (icon) b.append(svgIcon(icon, 14));
      if (label) {
        const sp = document.createElement('span');
        sp.textContent = label;
        if (icon) sp.style.marginLeft = '6px';
        b.append(sp);
      }
      if (hint) b.title = hint;
      try { b.setAttribute('aria-label', label || hint || 'кнопка'); } catch {}
      Object.assign(b.style, { display: 'inline-flex', alignItems: 'center', justifyContent: 'center', background: 'var(--btn)', color: 'var(--txt)', border: '1px solid var(--border-soft)', borderRadius: '8px', padding: icon && !label ? '5px' : '4px 10px', cursor: 'pointer', font: 'inherit', fontSize: '11px', whiteSpace: 'nowrap', transition: 'background .12s ease' });
      b.onmouseenter = () => { if (b.getAttribute('data-active') !== '1') b.style.background = 'var(--btn-hover)'; };
      b.onmouseleave = () => { if (b.getAttribute('data-active') !== '1') b.style.background = 'var(--btn)'; };
      return b;
    };

    const pill = document.createElement('button');
    pill.id = '__dsnf3_pill';
    pill.title = 'Domain Sniffer: показать собранные домены';
    const pillDot = document.createElement('span');
    Object.assign(pillDot.style, { width: '8px', height: '8px', borderRadius: '50%', background: '#3fb950', flex: '0 0 auto' });
    const pillTxt = document.createElement('span');
    pillTxt.textContent = '0';
    Object.assign(pill.style, { position: 'fixed', bottom: '14px', right: '14px', zIndex: 2147483647, display: 'none', alignItems: 'center', gap: '7px', background: blurOK ? 'var(--glass)' : 'var(--glass-solid)', backdropFilter: blurOK ? 'blur(20px) saturate(1.5)' : 'none', WebkitBackdropFilter: blurOK ? 'blur(20px) saturate(1.5)' : 'none', color: 'var(--txt)', border: '1px solid var(--border)', borderRadius: '14px', padding: '8px 13px', font: '600 12px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace', cursor: 'pointer', boxShadow: 'var(--shadow)' });
    pill.append(pillDot, pillTxt);

    const box = document.createElement('div');
    box.id = '__dsnf3_box';
    Object.assign(box.style, { position: 'fixed', bottom: '14px', right: '14px', zIndex: 2147483647, width: '640px', maxWidth: 'calc(100vw - 20px)', maxHeight: 'calc(100vh - 24px)', display: 'none', flexDirection: 'column', overflow: 'hidden', background: blurOK ? 'var(--glass)' : 'var(--glass-solid)', backdropFilter: blurOK ? 'blur(24px) saturate(1.5)' : 'none', WebkitBackdropFilter: blurOK ? 'blur(24px) saturate(1.5)' : 'none', color: 'var(--txt)', border: '1px solid var(--border)', borderRadius: '16px', font: '12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace', boxShadow: 'var(--shadow), inset 0 1px 0 var(--hl)', padding: '12px' });

    // Изоляция клавиатурных событий: набор текста в поиске/настройках не должен триггерить хоткеи сайта (YouTube/Gmail/GitHub)
    const stopKeyLeak = (e) => {
      if (e && e.type === 'keydown' && e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === 'KeyD') return;
      if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
    };
    box.addEventListener('keydown', stopKeyLeak);
    box.addEventListener('keyup', stopKeyLeak);
    box.addEventListener('keypress', stopKeyLeak);

    // панель не должна вылезать за экран (например, при 125% зуме и открытом ⚙)
    const clampPanel = () => {
      try {
        if (box.style.display === 'none') return;
        const r = box.getBoundingClientRect();
        if (r.top < 8 || r.left < 4 || r.bottom > window.innerHeight - 8 || r.right > window.innerWidth - 4) {
          box.style.top = Math.max(8, Math.min(r.top, window.innerHeight - r.height - 8)) + 'px';
          box.style.left = Math.max(4, Math.min(r.left, window.innerWidth - r.width - 4)) + 'px';
          box.style.right = 'auto';
          box.style.bottom = 'auto';
        }
      } catch {}
    };
    window.addEventListener('resize', clampPanel);

    const applyTheme = () => {
      const L = isLight();
      const V = L ? {
        '--glass': 'rgba(255,255,255,.70)', '--glass-solid': 'rgba(250,250,251,.97)',
        '--border': 'rgba(0,0,0,.16)', '--border-soft': 'rgba(0,0,0,.09)',
        '--txt': '#1f2328', '--muted': '#59636e', '--accent': '#0969da',
        '--btn': 'rgba(0,0,0,.05)', '--btn-hover': 'rgba(0,0,0,.10)',
        '--list': 'rgba(0,0,0,.045)', '--row-hover': 'rgba(0,0,0,.06)',
        '--chip': 'rgba(0,0,0,.07)', '--bad': '#cf222e', '--badbg': 'rgba(207,34,46,.07)',
        '--hl': 'rgba(255,255,255,.65)', '--shadow': '0 16px 48px rgba(0,0,0,.22)',
      } : {
        '--glass': 'rgba(22,24,28,.82)', '--glass-solid': 'rgba(20,22,26,.96)',
        '--border': 'rgba(255,255,255,.16)', '--border-soft': 'rgba(255,255,255,.09)',
        '--txt': '#e6edf3', '--muted': '#9198a1', '--accent': '#4493f8',
        '--btn': 'rgba(255,255,255,.07)', '--btn-hover': 'rgba(255,255,255,.13)',
        '--list': 'rgba(0,0,0,.28)', '--row-hover': 'rgba(255,255,255,.06)',
        '--chip': 'rgba(255,255,255,.08)', '--bad': '#ff7b72', '--badbg': 'rgba(248,81,73,.10)',
        '--hl': 'rgba(255,255,255,.10)', '--shadow': '0 16px 48px rgba(0,0,0,.5)',
      };
      for (const el of [pill, box]) {
        el.style.colorScheme = L ? 'light' : 'dark';
        for (const [k, v] of Object.entries(V)) el.style.setProperty(k, v);
      }
      themeBtn.title = 'Тема: ' + (theme === 'auto' ? 'как у системы' : theme === 'dark' ? 'тёмная' : 'светлая') + ' (клик — переключить)';
    };

    const header = document.createElement('div');
    Object.assign(header.style, { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '6px', marginBottom: '8px', cursor: 'move', userSelect: 'none', touchAction: 'none' });
    const hLeft = document.createElement('div');
    Object.assign(hLeft.style, { display: 'flex', alignItems: 'center', gap: '8px', flex: '0 1 auto', overflow: 'hidden' });
    const grip = svgIcon('grip', 14);
    grip.style.color = 'var(--muted)';
    const title = document.createElement('span');
    title.textContent = 'Domain Sniffer';
    Object.assign(title.style, { fontSize: '12px', fontWeight: '700', letterSpacing: '.02em', color: 'var(--txt)', whiteSpace: 'nowrap' });
    hLeft.append(grip, title);
    const btnGroup = document.createElement('div');
    Object.assign(btnGroup.style, { display: 'flex', gap: '3px', alignItems: 'center', flex: '0 0 auto' });
    header.append(hLeft, btnGroup);

    // перетаскивание панели за шапку (мышь + touch через pointer events) + запоминание позиции
    header.onpointerdown = (e) => {
      if ((e.pointerType === 'mouse' && e.button !== 0) || (e.target.closest && e.target.closest('button'))) return;
      e.preventDefault();
      const r = box.getBoundingClientRect();
      const sx = e.clientX - r.left, sy = e.clientY - r.top;
      box.style.left = r.left + 'px'; box.style.top = r.top + 'px';
      box.style.right = 'auto'; box.style.bottom = 'auto';
      try { if (header.setPointerCapture) header.setPointerCapture(e.pointerId); } catch {}
      const move = (ev) => {
        // тащить можно только в пределах экрана — панель не уйдёт за край
        const x = Math.max(4, Math.min(ev.clientX - sx, window.innerWidth - r.width - 4));
        const y = Math.max(8, Math.min(ev.clientY - sy, window.innerHeight - r.height - 8));
        box.style.left = x + 'px'; box.style.top = y + 'px';
      };
      const up = () => {
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', up);
        window.removeEventListener('pointercancel', up);
        try { if (header.releasePointerCapture) header.releasePointerCapture(e.pointerId); } catch {}
        try {
          if (UI_CFG.pos === 'remember') {
            const rr = box.getBoundingClientRect();
            gmSet('__dsnf3_pos', { x: Math.round(Math.max(4, rr.left)), y: Math.round(Math.max(8, rr.top)) });
          }
        } catch {}
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
      window.addEventListener('pointercancel', up);
    };

    const reloadBtn = mkBtn('', 'Перезагрузить сайт и собрать домены заново (список накапливается)', 'refresh');
    const modeBtn = mkBtn('Поддомены', 'Показывать все поддомены или только корневые домены');
    const copyBtn = mkBtn('Список', 'Скопировать весь список доменов');
    const probBtn = mkBtn('Проблемные', 'Скопировать только заблокированные и «не в прокси» домены — готовый список для прокси-листа роутера');
    const checkBtn = mkBtn('Проверить', 'Проверить домены с реальным трафиком: реестр блокировок + IP-подсети + живые пробы у вашего провайдера (DPI / полная / ~16-20КБ / замедление). Ссылки из DOM не проверяются; отдельный домен — кликом по строке');
    const chbBtn = mkBtn('Регионы', 'Проверить домен текущего сайта по регионам РФ (cheburcheck.ru): ~1-2 мин на домен, сканируются по одному, кэш 6 ч. Shift+клик — поставить в очередь видимые домены (до ' + CFG.limits.chbQueue + ')');
    const tspuBtn = mkBtn('Доступность хостингов', 'Проверка доступности популярных зарубежных хостингов (Cloudflare, AWS, Fastly…): обрывает ли провайдер передачу после ~16-20 КБ — из-за этого сайты на таких хостингах открываются не полностью. Тест шлёт 64 КБ данных на 5 хостингов и показывает, где обрыв (~15 сек)');
    const pauseBtn = mkBtn('Пауза', 'Приостановить/возобновить сбор доменов (наблюдатели отключаются, новые запросы не записываются)');
    const clearBtn = mkBtn('', 'Очистить собранный список', 'trash');
    const helpBtn = mkBtn('?', 'Справка: что означают статусы и кнопки');
    const themeBtn = mkBtn('', 'Тема (клик — переключить: система / тёмная / светлая)', 'theme');
    const minBtn = mkBtn('—', 'Свернуть');
    const gearBtn = mkBtn('', 'Маршрут через прокси: подключение к Clash API роутера/ПК (Podkop/Forkop/NetShift/sing-box/clash)', 'gear');
    applyTheme();
    try {
      const mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)');
      if (mq && mq.addEventListener) mq.addEventListener('change', () => { if (theme === 'auto') applyTheme(); });
    } catch {}

    // настройки интерфейса: автоскрытие в fullscreen, прозрачность в покое, хоткей
    const UI_CFG = (() => { try { return Object.assign({ fsHide: true, pillOp: 100, panelOp: 100, pos: 'corner' }, gmGet('__dsnf3_ui', {}) || {}); } catch { return { fsHide: true, pillOp: 100, panelOp: 100, pos: 'corner' }; } })();
    const saveUi = () => { try { gmSet('__dsnf3_ui', UI_CFG); } catch {} };
    const applyUiCfg = () => {
      pill.style.opacity = String(UI_CFG.pillOp / 100);
      box.style.opacity = String(UI_CFG.panelOp / 100);
      pill.style.transition = 'opacity .15s ease';
      pill.onmouseenter = () => { pill.style.opacity = '1'; };
      pill.onmouseleave = () => { pill.style.opacity = String(UI_CFG.pillOp / 100); };
      if (UI_CFG.panelOp < 100) {
        box.style.transition = 'opacity .15s ease';
        box.onmouseenter = () => { box.style.opacity = '1'; };
        box.onmouseleave = () => { box.style.opacity = String(UI_CFG.panelOp / 100); };
      } else {
        box.onmouseenter = null;
        box.onmouseleave = null;
      }
    };

    // строка действий (текстовые кнопки) — под шапкой, чтобы ничего не ломалось на узких экранах
    const actionRow = document.createElement('div');
    Object.assign(actionRow.style, { display: 'flex', gap: '5px', marginBottom: '8px', flexWrap: 'wrap' });

    // отключаем браузерное автозаполнение и менеджеры паролей: без настоящего type="password"
    // и с явными ignore-атрибутами ни сайт, ни панель не воспринимаются как форма логина
    const noAutofill = (el, name) => {
      if (el.tagName === 'INPUT') el.type = 'text';
      el.name = name;
      el.autocomplete = 'off';
      el.spellcheck = false;
      el.setAttribute('autocorrect', 'off');
      el.setAttribute('autocapitalize', 'off');
      el.setAttribute('data-lpignore', 'true');
      el.setAttribute('data-1p-ignore', 'true');
      el.setAttribute('data-bwignore', 'true');
      el.setAttribute('data-form-type', 'other');
      el.setAttribute('aria-autocomplete', 'none');
      return el;
    };

    // настройки подключения к Clash API
    const settings = document.createElement('div');
    Object.assign(settings.style, { display: 'none', marginTop: '10px', borderTop: '1px solid var(--border-soft)', paddingTop: '10px', flex: '0 1 auto', minHeight: '80px', overflowY: 'auto' });
    const urlIn = noAutofill(document.createElement('input'), '__dsnf3_clash_url');
    urlIn.placeholder = 'Clash API, напр. http://192.168.1.1:9090';
    Object.assign(urlIn.style, { display: 'block', width: '100%', boxSizing: 'border-box', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '8px', color: 'var(--txt)', font: 'inherit', fontSize: '11px', padding: '5px 8px', marginBottom: '6px' });
    let savedSecret = (() => { const s = gmGet('__dsnf3_route', null); return s && typeof s.secret === 'string' ? s.secret : ''; })();
    const secIn = noAutofill(document.createElement('input'), '__dsnf3_clash_sec');
    secIn.placeholder = savedSecret ? 'секрет задан — оставьте пустым, чтобы не менять' : 'секрет (если задан на роутере)';
    // визуальная маскировка вместо type="password", чтобы менеджеры паролей не автозаполняли поля на сайтах
    Object.assign(secIn.style, { display: 'block', width: '100%', boxSizing: 'border-box', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '8px', color: 'var(--txt)', font: 'inherit', fontSize: '11px', padding: '5px 8px', marginBottom: '6px', webkitTextSecurity: 'disc' });
    const applyBtn = mkBtn('Подключить', 'Проверить адрес и подключиться');
    const clearSecBtn = mkBtn('Сбросить секрет', 'Удалить сохранённый секрет Clash API');
    const syncSecUi = () => {
      secIn.placeholder = savedSecret ? 'секрет задан — оставьте пустым, чтобы не менять' : 'секрет (если задан на роутере)';
      clearSecBtn.style.display = savedSecret ? 'inline-flex' : 'none';
    };
    syncSecUi();
    clearSecBtn.onclick = () => {
      savedSecret = ''; ROUTE.secret = ''; secIn.value = '';
      const cur = gmGet('__dsnf3_route', null);
      if (cur && typeof cur === 'object') gmSet('__dsnf3_route', { url: cur.url || '', secret: '' });
      syncSecUi();
      setStat.textContent = 'Секрет сброшен';
    };
    const setStat = document.createElement('span');
    Object.assign(setStat.style, { fontSize: '10px', color: 'var(--muted)', marginLeft: '6px' });
    applyBtn.onclick = async () => {
      if (applyBtn.disabled) return;
      applyBtn.disabled = true; setStat.textContent = '…проверяю';
      try {
        const secret = secIn.value.trim() || savedSecret;
        const res = await connectRoute(urlIn.value, secret, true);
        if (res.ok) {
          savedSecret = ROUTE.secret;
          secIn.value = ''; // секрет не остаётся в DOM
          syncSecUi();
          echoCheck(true);
        }
        setStat.textContent = res.msg;
      } finally { applyBtn.disabled = false; render(); }
    };
    const srow = document.createElement('div');
    Object.assign(srow.style, { display: 'flex', alignItems: 'center', gap: '4px', flexWrap: 'wrap' });
    srow.append(applyBtn, clearSecBtn, setStat);
    const clashHint = document.createElement('div');
    clashHint.textContent = 'Секрет хранится только в хранилище менеджера скриптов и не показывается сайту. Подключение разрешено только к локальным адресам (127.0.0.1, 192.168.x.x, 10.x, 172.16–31.x).';
    Object.assign(clashHint.style, { fontSize: '10px', color: 'var(--muted)', marginTop: '4px' });
    settings.append(urlIn, secIn, srow, clashHint);

    // режим сбора ссылок со страницы
    const lmLabel = document.createElement('div');
    lmLabel.textContent = 'Сбор ссылок со страницы:';
    Object.assign(lmLabel.style, { fontSize: '10px', color: 'var(--muted)', margin: '12px 0 4px' });
    const lmSel = document.createElement('select');
    [['all', 'Все ссылки (по умолчанию)'], ['internal', 'Только внутренние (свой корневой домен)'], ['off', 'Не собирать ссылки вообще']].forEach(([v, t]) => { const o = document.createElement('option'); o.value = v; o.textContent = t; lmSel.append(o); });
    lmSel.value = LINKMODE;
    Object.assign(lmSel.style, { width: '100%', boxSizing: 'border-box', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '8px', color: 'var(--txt)', font: 'inherit', fontSize: '11px', padding: '5px 8px' });
    const lmHint = document.createElement('div');
    lmHint.textContent = 'Ссылки — домены, которые страница не загружала, а просто упоминала (выдача поиска, футеры, README). Уже собранные лишние убираются сразу.';
    Object.assign(lmHint.style, { fontSize: '10px', color: 'var(--muted)', marginTop: '4px' });
    lmSel.onchange = () => { LINKMODE = lmSel.value; try { gmSet('__dsnf3_linkmode', LINKMODE); } catch {} purgeLinkMode(); render(); };
    settings.append(lmLabel, lmSel, lmHint);

    // игнор-лист с масками
    const igLabel = document.createElement('div');
    igLabel.textContent = 'Игнор-лист — домены по маскам не собирать вовсе:';
    Object.assign(igLabel.style, { fontSize: '10px', color: 'var(--muted)', margin: '12px 0 4px' });
    const igTa = noAutofill(document.createElement('textarea'), '__dsnf3_ignore');
    igTa.rows = 3;
    igTa.placeholder = '*.doubleclick.net\nads.*\n*betting*';
    Object.assign(igTa.style, { display: 'block', width: '100%', boxSizing: 'border-box', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '8px', color: 'var(--txt)', font: 'inherit', fontSize: '11px', padding: '5px 8px', resize: 'vertical' });
    const igSave = mkBtn('Сохранить', 'Применить маски и удалить совпавшие домены из списка');
    const igStat = document.createElement('span');
    Object.assign(igStat.style, { fontSize: '10px', color: 'var(--muted)', marginLeft: '6px' });
    igSave.onclick = () => {
      try { gmSet('__dsnf3_ignore', igTa.value); } catch {}
      IGNORE.arr = parseIgnore(igTa.value);
      const removed = purgeIgnored();
      igStat.textContent = 'Масок: ' + IGNORE.arr.length + (removed ? ' · удалено из списка: ' + removed : '');
      render();
      setTimeout(() => { igStat.textContent = ''; }, 4000);
    };
    const igRow = document.createElement('div');
    Object.assign(igRow.style, { display: 'flex', alignItems: 'center', gap: '4px', marginTop: '6px' });
    igRow.append(igSave, igStat);
    settings.append(igLabel, igTa, igRow);

    // интерфейс: скрытие в fullscreen, прозрачность, хоткей
    const uiHead = document.createElement('div');
    uiHead.textContent = 'Интерфейс:';
    Object.assign(uiHead.style, { fontSize: '10px', color: 'var(--muted)', margin: '12px 0 4px' });
    const fsChk = document.createElement('input');
    fsChk.type = 'checkbox';
    fsChk.checked = !!UI_CFG.fsHide;
    fsChk.style.accentColor = 'var(--accent)';
    const fsLbl = document.createElement('span');
    fsLbl.textContent = 'скрывать кнопку и панель в полноэкранном режиме (видео, F11)';
    Object.assign(fsLbl.style, { fontSize: '10px', color: 'var(--txt)' });
    const fsRow = document.createElement('label');
    Object.assign(fsRow.style, { display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '6px', cursor: 'pointer' });
    fsRow.append(fsChk, fsLbl);
    fsChk.onchange = () => { UI_CFG.fsHide = fsChk.checked; saveUi(); syncVisibility(); };
    const mkUiSel = (key, label, opts, isNum) => {
      const row = document.createElement('label');
      Object.assign(row.style, { display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '6px', fontSize: '10px', color: 'var(--txt)' });
      const sp = document.createElement('span'); sp.textContent = label;
      const sel = document.createElement('select');
      opts.forEach(([v, t]) => { const o = document.createElement('option'); o.value = String(v); o.textContent = t; sel.append(o); });
      sel.value = String(UI_CFG[key]);
      Object.assign(sel.style, { background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '6px', color: 'var(--txt)', font: 'inherit', fontSize: '10px', padding: '2px 4px' });
      sel.onchange = () => { UI_CFG[key] = isNum ? +sel.value : sel.value; saveUi(); applyUiCfg(); };
      row.append(sp, sel);
      return row;
    };
    const pillSelRow = mkUiSel('pillOp', 'Прозрачность кнопки (в покое):', [[100, 'обычная'], [70, '70%'], [40, '40%'], [20, 'почти невидима']], true);
    const panelSelRow = mkUiSel('panelOp', 'Прозрачность панели (в покое):', [[100, 'обычная'], [85, '85%'], [70, '70%']], true);
    const posSelRow = mkUiSel('pos', 'Положение панели:', [['corner', 'Всегда справа снизу'], ['remember', 'Запоминать перетаскивание']], false);
    const posSel = posSelRow.querySelector('select');
    posSel.value = UI_CFG.pos;
    posSel.onchange = () => { UI_CFG.pos = posSel.value; saveUi(); syncVisibility(); };
    const hkHint = document.createElement('div');
    hkHint.textContent = 'Alt+Shift+D — быстро скрыть/показать всю панель и кнопку (работает и без настроек).';
    Object.assign(hkHint.style, { fontSize: '10px', color: 'var(--muted)', marginTop: '4px' });
    settings.append(uiHead, fsRow, pillSelRow, panelSelRow, posSelRow, hkHint);

    gearBtn.onclick = () => {
      const show = settings.style.display === 'none';
      settings.style.display = show ? 'block' : 'none';
      if (show) {
        const saved = gmGet('__dsnf3_route', null);
        savedSecret = saved && typeof saved.secret === 'string' ? saved.secret : '';
        urlIn.value = (saved && typeof saved.url === 'string' && saved.url) || (ROUTE.base || '');
        secIn.value = ''; // сохранённый секрет не кладём в DOM
        syncSecUi();
        try { igTa.value = String(gmGet('__dsnf3_ignore', '') || ''); } catch {}
        lmSel.value = LINKMODE;
        // сеть трогаем только по явному открытию настроек, а не на каждой странице
        if (hasGM) { detectRoute(); echoCheck(false); }
      }
      requestAnimationFrame(clampPanel); // после роста панели — вписать её в экран
    };

    const list = document.createElement('div');
    Object.assign(list.style, { maxHeight: '420px', minHeight: '120px', flex: '0 1 auto', overflow: 'auto', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '10px', padding: '6px', userSelect: 'text' });

    // фильтры-чипсы: сразу видно, сколько проблем и сколько доступно
    const filters = document.createElement('div');
    Object.assign(filters.style, { display: 'flex', gap: '5px', marginBottom: '8px', flexWrap: 'wrap' });
    const mkChip = (key) => {
      const c = document.createElement('button');
      Object.assign(c.style, { background: 'var(--chip)', color: 'var(--txt)', border: '1px solid transparent', borderRadius: '999px', padding: '4px 11px', cursor: 'pointer', font: 'inherit', fontSize: '11px', whiteSpace: 'nowrap', transition: 'background .12s ease' });
      c.onclick = () => { viewFilter = key; render(); };
      filters.append(c);
      return c;
    };
    const chipAll = mkChip('all');
    const chipBad = mkChip('bad');
    const chipOk = mkChip('ok');
    // «Только трафик»: скрыть домены-ссылки (например, результаты поиска или футеры) —
    // показать лишь то, что страница реально загружала
    const chipNet = mkChip('net');
    chipNet.onclick = () => { linkOnly = !linkOnly; try { gmSet('__dsnf3_linkonly', linkOnly); } catch {} render(); };
    chipNet.title = 'Переключить: только реально загруженные домены / все вместе с доменами-ссылками';

    // живой поиск по доменам
    let query = '';
    const searchIn = noAutofill(document.createElement('input'), '__dsnf3_search');
    searchIn.placeholder = 'Поиск по доменам…';
    searchIn.title = 'Живой фильтр: показываются домены, содержащие введённый текст (Esc — очистить)';
    Object.assign(searchIn.style, { display: 'block', width: '100%', boxSizing: 'border-box', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '999px', color: 'var(--txt)', font: 'inherit', fontSize: '11px', padding: '5px 12px', outline: 'none', marginBottom: '8px' });
    searchIn.oninput = () => { query = searchIn.value.trim().toLowerCase(); render(); };
    searchIn.onkeydown = (e) => { if (e.key === 'Escape') { searchIn.value = ''; query = ''; render(); } };

    // вся документация — внутри панели по кнопке «?»
    const help = document.createElement('div');
    Object.assign(help.style, { display: 'none', background: 'var(--list)', border: '1px solid var(--border-soft)', borderRadius: '10px', padding: '10px 12px', fontSize: '11px', lineHeight: '1.55', color: 'var(--txt)', overflow: 'auto', maxHeight: '420px', minHeight: '120px', flex: '0 1 auto', userSelect: 'text' });
    const hSec = (txt) => { const e = document.createElement('div'); e.textContent = txt; Object.assign(e.style, { color: 'var(--accent)', fontWeight: '700', margin: '10px 0 3px', letterSpacing: '.02em' }); return e; };
    const hLine = (txt) => { const e = document.createElement('div'); e.textContent = txt; Object.assign(e.style, { marginBottom: '3px' }); return e; };
    help.append(
      hSec('Что это'),
      hLine('Скрипт собирает все домены, которые загружает сайт, и проверяет, какие из них заблокированы у вашего провайдера — чтобы было видно, почему сайт не работает или работает плохо.'),
      hSec('Кнопки'),
      hLine('«Проверить» — проверить домены с реальным трафиком: реестр блокировок + живые пробы у вашего провайдера. Ссылки из DOM не проверяются; отдельный домен — кликом по строке.'),
      hLine('«Регионы» — домен текущего сайта проверяют десятки сканеров по России (cheburcheck.ru): видно, блокировка общая или только у вашего оператора. Долго (~1-2 мин), кэш 6 ч. Клик по статус-строке во время скана — отменить.'),
      hLine('«Пауза» — приостановить сбор доменов и фоновые проверки (наблюдатели отключаются). Alt+Shift+D — скрыть/показать панель.'),
      hLine('Иконки в шапке: обновить (перезагрузить сайт и собрать заново) · шестерёнка (подключение к Clash API роутера Podkop/Forkop/NetShift) · тема · корзина (очистить) · «—» (свернуть).'),
      hLine('«Список» — скопировать весь список доменов в буфер обмена · «Проблемные» — только заблокированные и «не в прокси» (готовый список для прокси-листа роутера).'),
      hLine('Шестерёнка также содержит: режим сбора ссылок (все / только внутренние / не собирать) и игнор-лист с масками (*.doubleclick.net, ads.*, *betting* — домены по маскам не собираются вовсе).'),
      hSec('Статусы (проверка у вашего провайдера)'),
      hLine('● OK — доступен (зелёная точка)'),
      hLine('● DPI — сброс соединения, похоже на блокировку по имени домена (SNI)'),
      hLine('● IP — нет ответа, похоже на полную блокировку по IP'),
      hLine('● 16-20КБ — обрыв после ~16-20КБ, «частичная» блокировка страницы'),
      hLine('● обрыв — соединение оборвалось после большого объёма'),
      hLine('● медленно — похоже на замедление (троттлинг)'),
      hLine('● геоблок 451 — сайт сам ограничил доступ (HTTP 451) · ● нет DNS — домен не существует (NXDOMAIN)'),
      hLine('В подробностях под строкой: «домен в реестре блокировок», «IP-подсеть в реестре» (хостинг типа Hetzner/Cloudflare).'),
      hLine('HTTP 403/405 у некоторых сайтов — это анти-бот проверка, а не блокировка (так отвечают даже там, где не заблокированы).'),
      hSec('Про «заморозку» (обрыв после 16-20 КБ)'),
      hLine('Оборудование провайдера обрывает соединение к некоторым зарубежным хостингам после передачи ~16-20 КБ. Страница успевает открыться (текст виден), но картинки, файлы и видео не догружаются — сайт «виснет».'),
      hLine('Кнопка «Доступность хостингов» проверяет это: отправляет 64 КБ данных на 5 крупных зарубежных хостингов (Cloudflare, AWS, Fastly…) и смотрит, где передача обрывается. Обычная кнопка «Проверить» POST-данные на чужие сайты не отправляет.'),
      hLine('Что делать: добавить такой сайт в прокси/VPN-лист роутера — через VPN заморозка не действует.'),
      hSec('Маршрут (нужен Clash API — шестерёнка)'),
      hLine('«через прокси» — домен идёт через VPN/прокси (показана цепочка) · «напрямую» — идёт в обход (и по какому правилу)'),
      hLine('со знаком «?» — определено косвенно, без Clash API (по реестру и задержкам)'),
      hLine('Красная строка «заблокирован и НЕ в прокси» — добавьте домен в прокси-лист роутера, и сайт заработает.'),
      hSec('Мелочи'),
      hLine('Иконка глобуса на строке — регион-чек этого домена по РФ'),
      hLine('клик по имени домена или иконке копирования — скопировать этот домен'),
      hLine('клик по остальной строке — перепроверить один домен · число справа — задержка в мс'),
      hLine('По умолчанию показываются только домены, которые страница реально загружала. Чип «Только трафик» переключает: появятся домены-ссылки — приглушённые строки с бейджем «ссылка» внизу списка (результаты поиска, футеры, README — страница их не загружала).'),
      hLine('Строка поиска над списком — живой фильтр по подстроке (Esc — очистить).'),
      hLine('Результаты «Доступности хостингов» и предупреждения показываются в карточке под списком и не исчезают сами — закрыть её можно крестиком.'),
      hLine('Шапку можно тащить мышью или пальцем. По умолчанию панель всегда открывается справа снизу; в ⚙ можно включить «Запоминать перетаскивание». Панель всегда вписывается в экран.'),
      hLine('Alt+Shift+D — быстро скрыть/показать скрипт. В ⚙ есть автоскрытие в полноэкранном режиме и прозрачность кнопки/панели.'),
      hLine('Список доменов и статусы сохраняются при переходах по сайту в хранилище менеджера скриптов (сайту недоступны; кнопка «Очистить» удаляет).'),
      hSec('Безопасность и приватность'),
      hLine('Панель изолирована в закрытом Shadow DOM, а собранные данные и секрет Clash API хранятся в хранилище менеджера скриптов — страница не может их прочитать или подделать.'),
      hLine('Живые пробы идут только по кнопке и только к доменам с реальным трафиком; локальные/приватные адреса пропускаются.'),
      hLine('Внешние запросы: реестр antifilter.download, DoH (dns.google / cloudflare-dns.com), cheburcheck.ru (имя проверяемого домена), гео IP через ip-api.com (HTTP), эхо-сервисы Cloudflare и sypexgeo (только при открытии настроек/подключении).'),
    );

    const statusbar = document.createElement('div');
    Object.assign(statusbar.style, { marginTop: '8px', fontSize: '10px', lineHeight: '1.5', color: 'var(--muted)', cursor: 'pointer' });
    statusbar.title = 'Во время регион-чека: клик здесь — отменить текущий скан и очистить очередь';

    const routebar = document.createElement('div');
    Object.assign(routebar.style, { marginTop: '2px', fontSize: '10px', lineHeight: '1.5', color: 'var(--accent)', overflowWrap: 'anywhere' });
    routebar.title = 'Маршрутизация: кто идёт через прокси, кто напрямую. Без Clash API — только внешний IP/сплит';

    // карточка важных результатов (тест провайдера, предупреждения) — не исчезает, закрывается крестиком
    const resBar = document.createElement('div');
    Object.assign(resBar.style, { display: 'none', marginTop: '8px', background: 'var(--chip)', border: '1px solid var(--accent)', borderRadius: '10px', padding: '8px 10px', fontSize: '11px', lineHeight: '1.5', color: 'var(--txt)', alignItems: 'flex-start', gap: '8px' });
    const resTxt = document.createElement('div');
    Object.assign(resTxt.style, { flex: '1 1 auto', overflowWrap: 'anywhere' });
    const resX = document.createElement('span');
    resX.textContent = '✕';
    resX.title = 'Скрыть результат';
    Object.assign(resX.style, { flex: '0 0 auto', cursor: 'pointer', opacity: '.6', fontSize: '11px' });
    resX.onmouseenter = () => { resX.style.opacity = '1'; };
    resX.onmouseleave = () => { resX.style.opacity = '.6'; };
    resX.onclick = () => { resBar.style.display = 'none'; };
    resBar.append(resTxt, resX);

    // копирование в буфер (GM_setClipboard → Clipboard API → запасной textarea)
    const copyText = async (text) => {
      if (gmClip(text)) return true;
      try { await navigator.clipboard.writeText(text); return true; } catch {}
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        Object.assign(ta.style, { position: 'fixed', left: '-9999px', top: '0' });
        root.appendChild(ta);
        ta.focus(); ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        return !!ok;
      } catch { return false; }
    };
    // клик по статус-бару во время регион-чека — отмена текущего скана и очереди
    statusbar.onclick = () => {
      if (!CHB.busy && !chbQueue.length) return;
      cancelChb();
      flashStatus('Регион-чек отменён');
    };
    const flashStatus = (msg) => { statusMsg = msg; renderSoon(); setTimeout(() => { if (statusMsg === msg) { statusMsg = ''; renderSoon(); } }, 2000); };

    // бейдж статуса: цветная точка + короткая подпись (без эмодзи)
    // бейдж статуса: цветная точка + подпись; непроверенные — тихая полая точка без чипа
    const mkBadge = (badge, busy) => {
      const wrap = document.createElement('span');
      Object.assign(wrap.style, { display: 'inline-flex', alignItems: 'center', gap: '5px', flex: '0 0 auto', padding: '3px 8px', borderRadius: '7px', whiteSpace: 'nowrap' });
      const dot = document.createElement('span');
      dot.style.width = '7px'; dot.style.height = '7px'; dot.style.borderRadius = '50%';
      const label = document.createElement('span');
      label.style.fontSize = '10px';
      label.style.fontWeight = '600';
      if (busy) {
        wrap.style.background = 'var(--chip)';
        dot.style.background = '#58a6ff';
        dot.style.animation = '__dsnf3_pulse 1.2s ease-in-out infinite';
        label.textContent = 'проверка';
        label.style.color = '#58a6ff';
        wrap.append(dot, label);
      } else if (badge && badge.t) {
        wrap.style.background = 'var(--chip)';
        dot.style.background = badge.c || 'var(--muted)';
        label.textContent = badge.t;
        label.style.color = badge.c || 'var(--muted)';
        wrap.append(dot, label);
      } else {
        dot.style.border = '1.5px solid var(--muted)';
        dot.style.opacity = '.5';
        wrap.style.padding = '3px 4px';
        wrap.append(dot);
      }
      return wrap;
    };

    const mkRow = (r) => {
      const mood = r.busy ? 'busy' : (r.st || 'none');
      const row = document.createElement('div');
      Object.assign(row.style, { display: 'flex', flexDirection: 'column', gap: '1px', padding: '5px 7px', borderRadius: '9px', cursor: r.click ? 'pointer' : 'default', marginBottom: '3px', transition: 'background .1s ease, opacity .15s ease' });
      if (mood === 'bad') row.style.background = 'var(--badbg)';
      if (r.danger) row.style.borderLeft = '2px solid #f85149';
      if (r.linkOnly) row.style.opacity = '.58'; // наглядно: домен-ссылка приглушён целиком
      row.onmouseenter = () => { row.style.background = mood === 'bad' ? 'var(--badbg)' : 'var(--row-hover)'; row.style.opacity = '1'; };
      row.onmouseleave = () => { row.style.background = mood === 'bad' ? 'var(--badbg)' : 'transparent'; row.style.opacity = r.linkOnly ? '.58' : '1'; };

      const l1 = document.createElement('div');
      Object.assign(l1.style, { display: 'flex', alignItems: 'center', gap: '9px' });
      l1.append(mkBadge(r.badge, r.busy));
      const host = document.createElement('span');
      host.textContent = r.host;
      Object.assign(host.style, { flex: '1 1 auto', minWidth: '0', overflowWrap: 'anywhere', color: mood === 'bad' ? 'var(--bad)' : 'var(--txt)' });
      host.style.cursor = 'pointer';
      host.title = 'Нажмите, чтобы скопировать домен' + (r.linkOnly ? ' · домен-ссылка: страница его не загружала, он просто стоит ссылкой на странице' : '');
      host.onclick = (ev) => {
        ev.stopPropagation(); // не запускаем перепроверку строки
        copyText(r.host).then((okk) => flashStatus(okk ? 'Скопировано: ' + r.host : 'Не удалось скопировать'));
      };
      l1.append(host);
      if (r.ms) { const ms = document.createElement('span'); ms.textContent = r.ms + ' мс'; Object.assign(ms.style, { flex: '0 0 auto', color: 'var(--muted)', fontSize: '10px' }); l1.append(ms); }
      const cb = document.createElement('span');
      cb.title = 'Скопировать этот домен';
      Object.assign(cb.style, { flex: '0 0 auto', cursor: 'pointer', opacity: '.55', color: 'var(--muted)', display: 'flex' });
      cb.append(svgIcon('copy', 13));
      cb.onmouseenter = () => { cb.style.opacity = '1'; };
      cb.onmouseleave = () => { cb.style.opacity = '.55'; };
      cb.onclick = (ev) => {
        ev.stopPropagation();
        copyText(r.host).then((okk) => flashStatus(okk ? 'Скопировано: ' + r.host : 'Не удалось скопировать'));
      };
      l1.append(cb);
      if (hasGM && r.host && r.host.includes('.')) {
        const rb = document.createElement('span');
        rb.title = 'Регион-чек: блокировки по РФ через cheburcheck.ru (~1-2 мин, кэш 6 ч)';
        Object.assign(rb.style, { flex: '0 0 auto', cursor: 'pointer', opacity: '.55', color: 'var(--muted)', display: 'flex' });
        rb.append(svgIcon('globe', 13));
        rb.onmouseenter = () => { rb.style.opacity = '1'; };
        rb.onmouseleave = () => { rb.style.opacity = '.55'; };
        rb.onclick = (ev) => {
          ev.stopPropagation();
          if (enqueueChb(r.host) === 'full') flashStatus('Очередь регион-чека заполнена (' + CFG.limits.chbQueue + ')');
          chbPump();
        };
        l1.append(rb);
      }
      row.append(l1);
      // вторая строка — подробности (маршрут, регион, хостинг), только если есть что сказать
      const extra = (r.tag || '').trim();
      if (extra) {
        const l2 = document.createElement('div');
        l2.textContent = extra;
        Object.assign(l2.style, { fontSize: '10px', lineHeight: '1.45', color: 'var(--muted)', paddingLeft: '9px', overflowWrap: 'anywhere' });
        row.append(l2);
        row.title = extra;
      }
      if (r.click) row.onclick = () => {
        if (!hasGM) return;
        if (paused) { flashStatus('Сбор на паузе — нажмите «Продолжить» для проверки'); return; }
        if (!pushQueue(r.click)) { flashStatus('Домен уже проверяется или очередь заполнена'); return; }
        loadLists(false).then(() => runChecks());
      };
      return row;
    };

    const rowsFor = () => {
      const out = [];
      if (!rootOnly) {
        for (const h of domains.keys()) {
          const rec = domains.get(h) || {};
          if (linkOnly && !rec.net) continue; // «Только трафик»: скрыть домены-ссылки
          if (query && !h.includes(query)) continue; // живой поиск
          const s = info.get(h) || {};
          const parts = [];
          let danger = !!(s.status && s.status.blocked && s.route && s.route.direct);
          if (danger) parts.push('заблокирован и НЕ в прокси — добавьте в прокси-лист роутера');
          if (s.route) {
            if (s.route.rejected) parts.push('отклонён роутером: ' + s.route.via + (s.route.rule ? ' [' + s.route.rule + ']' : ''));
            else parts.push(s.route.direct ? 'напрямую' + (s.route.inferred ? '?' : '') + (s.route.rule ? ' [' + s.route.rule + ']' : '') : 'через прокси' + (s.route.inferred ? '?' : '') + ': ' + s.route.via);
          }
          const ct = chbTag(s);
          if (ct) parts.push(ct);
          if (s.err) parts.push(s.err);
          if (s.status) parts.push(s.status.tag);
          const blocked = !!(s.status && s.status.blocked);
          const neutral = !!(s.status && (s.status.primary === 'skip' || s.status.primary === 'nxdomain'));
          let badge = null;
          if (danger) badge = { t: 'не в прокси', c: '#f85149' };
          else if (s.status && s.status.primary && Object.prototype.hasOwnProperty.call(KIND_META, s.status.primary)) badge = { t: KIND_META[s.status.primary].t, c: KIND_META[s.status.primary].c };
          else if (s.status && s.status.blocked) badge = { t: 'в реестре', c: '#a371f7' };
          else if (!rec.net) badge = { t: 'ссылка', c: '#8b949e' }; // наглядная пометка домена-ссылки
          out.push({
            host: h,
            badge,
            tag: parts.join(' · '),
            blocked,
            danger,
            st: (blocked || danger) ? 'bad' : (s.status && !s.status.blocked && !neutral ? 'ok' : 'none'),
            ms: s.ms || null,
            linkOnly: !rec.net,
            busy: !!s.busy,
            click: hasGM ? h : null,
          });
        }
      } else {
        const map = new Map();
        for (const h of domains.keys()) {
          const rec = domains.get(h) || {};
          if (linkOnly && !rec.net) continue;
          const r = getRoot(h);
          if (query && !r.includes(query)) continue;
          let e = map.get(r);
          if (!e) { e = { host: r, subs: 0, blocked: 0, checked: 0, prox: 0, direct: 0 }; map.set(r, e); }
          e.subs++;
          const s = info.get(h);
          if (s && s.status && s.status.primary !== 'skip' && s.status.primary !== 'nxdomain') { e.checked++; if (s.status.blocked) e.blocked++; }
          if (s && s.route && !s.route.rejected) { if (s.route.direct) e.direct++; else e.prox++; }
        }
        for (const e of map.values()) {
          const parts = [];
          if (e.prox || e.direct) parts.push('маршрут: ' + (e.prox ? 'через прокси ' + e.prox : '') + (e.prox && e.direct ? ' · ' : '') + (e.direct ? 'напрямую ' + e.direct : '') + ' из ' + e.subs);
          if (e.blocked) parts.push(e.blocked + '/' + e.subs + ' заблокированы');
          else if (e.checked) parts.push('проблем не найдено');
          out.push({
            host: e.host,
            badge: e.blocked > 0 ? { t: e.blocked + '/' + e.subs, c: '#f85149' } : (e.checked ? { t: 'OK', c: '#3fb950' } : null),
            tag: parts.join(' · '),
            blocked: e.blocked > 0,
            danger: e.blocked > 0 && e.direct > 0 && e.prox === 0,
            st: e.blocked > 0 ? 'bad' : (e.checked && !e.blocked ? 'ok' : 'none'),
            ms: null,
            busy: false,
            click: null,
          });
        }
      }
      // проблемные — сверху, домены-ссылки — внизу
      out.sort((a, b) => ((b.blocked ? 1 : 0) - (a.blocked ? 1 : 0)) || ((b.danger ? 1 : 0) - (a.danger ? 1 : 0)) || ((a.linkOnly ? 1 : 0) - (b.linkOnly ? 1 : 0)) || getRoot(a.host).localeCompare(getRoot(b.host)) || a.host.localeCompare(b.host));
      return out;
    };

    const defaultStatus = () => {
      if (statusMsg) return statusMsg;
      if (paused) return 'Сбор приостановлен — нажмите «Продолжить»';
      if (CHB.busy) return 'Регион-чек ' + CHB.active + ' — ' + Math.max(0, Math.round((Date.now() - CHB.startedAt) / 1000)) + 'с (до ~' + Math.round(CFG.chb.probeTimeoutMs / 1000) + 'с) · ответов ' + CHB.parts + (CHB.online ? '/' + CHB.online : '') + (chbQueue.length ? ' · в очереди ' + chbQueue.length : '') + ' · клик здесь — отменить';
      if (running) return 'Проверка: осталось ' + queue.length + '…';
      if (preparing) return 'Подготовка проверки… (клик по «Стоп» отменит)';
      if (REG.loading) return 'Загрузка списков реестра…';
      if (SANITY.t && SANITY.fail && SANITY.fail.length >= 2) return 'Контрольные точки недоступны (' + SANITY.fail.join(', ') + ') — результаты могут быть недостоверны';
      if (REG.t) return 'Реестр: ' + REG.domCount.toLocaleString('ru-RU') + ' дом., ' + REG.netCount.toLocaleString('ru-RU') + ' подсетей · от ' + new Date(REG.t).toLocaleString('ru-RU');
      if (REG.err) return REG.err + ' — проверка только живыми пробами';
      if (!hasGM) return 'GM_xmlhttpRequest недоступен — проверка блокировок не работает';
      return 'Домены: ' + domains.size + (hostLimitHit ? ' (лимит ' + CFG.limits.maxHosts + ')' : '') + ' · «Проверить» — проверить блокировки';
    };

    // быстрый пересчёт для свёрнутой панели (без сортировки и пересборки DOM)
    const quickCounts = () => {
      let all = 0, bad = 0;
      if (!rootOnly) {
        for (const [h, rec] of domains) {
          if (linkOnly && !rec.net) continue;
          if (query && !h.includes(query)) continue;
          all++;
          const s = info.get(h);
          const blocked = !!(s && s.status && s.status.blocked);
          const danger = !!(blocked && s.route && s.route.direct);
          if (blocked || danger) bad++;
        }
      } else {
        const seen = new Set(), badRoots = new Set();
        for (const [h, rec] of domains) {
          if (linkOnly && !rec.net) continue;
          const r = getRoot(h);
          if (!seen.has(r)) { if (query && !r.includes(query)) continue; seen.add(r); all++; }
          const s = info.get(h);
          if (s && s.status && s.status.blocked) badRoots.add(r);
        }
        bad = badRoots.size;
      }
      return { all, bad };
    };

    let lastSig = '';
    const render = () => {
      // панель свёрнута: обновляем только счётчик на кнопке-пилюле
      if (box.style.display === 'none') {
        const q = quickCounts();
        pillTxt.textContent = String(q.all) + (q.bad ? ' / ' + q.bad : '');
        pillDot.style.background = q.bad ? '#f85149' : '#3fb950';
        return;
      }
      const all = rowsFor();
      const badN = all.filter((r) => r.st === 'bad').length;
      const okN = all.filter((r) => r.st === 'ok').length;
      const rows = viewFilter === 'all' ? all : all.filter((r) => r.st === viewFilter);
      pillTxt.textContent = String(all.length) + (badN ? ' / ' + badN : '');
      pillDot.style.background = badN ? '#f85149' : '#3fb950';
      checkBtn.textContent = (running || preparing) ? 'Стоп (' + queue.length + ')' : 'Проверить';
      pauseBtn.textContent = paused ? 'Продолжить' : 'Пауза';
      pauseBtn.setAttribute('data-active', paused ? '1' : '0');
      pauseBtn.style.background = paused ? 'var(--accent)' : 'var(--btn)';
      pauseBtn.style.color = paused ? '#fff' : 'var(--txt)';
      chipAll.textContent = 'Все · ' + all.length;
      chipBad.textContent = 'Проблемные · ' + badN;
      chipOk.textContent = 'Доступные · ' + okN;
      chipNet.textContent = 'Только трафик' + (linkOnly ? ' ✓' : '');
      for (const [c, k] of [[chipAll, 'all'], [chipBad, 'bad'], [chipOk, 'ok']]) {
        c.style.background = viewFilter === k ? 'var(--accent)' : 'var(--chip)';
        c.style.color = viewFilter === k ? '#fff' : 'var(--txt)';
        c.style.borderColor = 'transparent';
      }
      chipNet.style.background = linkOnly ? 'var(--accent)' : 'var(--chip)';
      chipNet.style.color = linkOnly ? '#fff' : 'var(--txt)';
      help.style.display = showHelp ? 'block' : 'none';
      list.style.display = showHelp ? 'none' : 'block';
      helpBtn.setAttribute('data-active', showHelp ? '1' : '0');
      helpBtn.style.background = showHelp ? 'var(--accent)' : 'var(--btn)';
      helpBtn.style.color = showHelp ? '#fff' : 'var(--txt)';
      const sig = JSON.stringify([rootOnly, statusMsg, running, preparing, paused, hostLimitHit, queue.length, REG.t, REG.err, viewFilter, showHelp, linkOnly, query, all.length, badN, okN, rows.map((r) => [r.host, r.badge && r.badge.t, r.tag, r.blocked, r.busy])]);
      if (sig !== lastSig) {
        lastSig = sig;
        const keepScroll = list.scrollTop; // сохраняем позицию прокрутки при перерисовке
        list.textContent = '';
        const frag = document.createDocumentFragment();
        if (!rows.length) {
          const d = document.createElement('div');
          d.textContent = query
            ? 'Ничего не найдено по запросу «' + query + '»'
            : all.length
              ? (viewFilter === 'bad' ? 'Проблемных доменов не найдено' : 'В этой категории пусто')
              : 'Пока пусто: домены появятся, когда сайт начнёт что-то загружать. Нажмите «Проверить», чтобы проверить найденные.';
          Object.assign(d.style, { color: 'var(--muted)', padding: '8px 4px' });
          frag.append(d);
        } else {
          rows.forEach((r) => frag.append(mkRow(r)));
        }
        list.append(frag);
        list.scrollTop = keepScroll;
      }
      const rt = ROUTE.ok
        ? 'Маршрут: ' + ROUTE.base.replace(/^https?:\/\//, '') + (ROUTE.lastPoll ? ' · опрос ' + new Date(ROUTE.lastPoll).toLocaleTimeString('ru-RU') : '')
        : (hasGM ? 'Маршрут: Clash API не найден — включите дашборд на роутере (Podkop/Forkop/NetShift) и задайте адрес в настройках' : '');
      const rtxt = [rt, echoText()].filter(Boolean).join('   ·   ');
      if (routebar.textContent !== rtxt) routebar.textContent = rtxt;
      const st = defaultStatus();
      if (statusbar.textContent !== st) statusbar.textContent = st;
      // важные переходные статусы подсвечиваются, рутинные остаются серыми
      statusbar.style.color = statusMsg ? 'var(--accent)' : 'var(--muted)';
      // тултип: последняя проверка хостингов или подсказка про отмену регион-чека
      const sbTitle = TSPU.last ? 'Последняя проверка хостингов — ' + TSPU.last : 'Во время регион-чека: клик здесь — отменить';
      if (statusbar.title !== sbTitle) statusbar.title = sbTitle;
      const tbTitle = TSPU.last ? 'Проверка доступности хостингов (клик — повторить). Последний результат: ' + TSPU.last : 'Проверка доступности популярных зарубежных хостингов (Cloudflare, AWS, Fastly…): обрывает ли провайдер передачу после ~16-20 КБ — из-за этого сайты на таких хостингах открываются не полностью. Тест шлёт 64 КБ данных на 5 хостингов и показывает, где обрыв (~15 сек)';
      if (tspuBtn.title !== tbTitle) tspuBtn.title = tbTitle;
    };
    renderFn = render;

    const showResult = (text) => {
      resTxt.textContent = text;
      resBar.style.display = 'flex';
      renderSoon();
    };
    showResultFn = showResult;

    const syncVisibility = () => {
      const hideAll = uiHidden || (UI_CFG.fsHide && document.fullscreenElement);
      pill.style.display = (!hideAll && !isOpen) ? 'flex' : 'none';
      box.style.display = (!hideAll && isOpen) ? 'flex' : 'none';
      if (isOpen && !hideAll) {
        if (UI_CFG.pos === 'corner') { // предсказуемое место по умолчанию
          box.style.left = ''; box.style.top = '';
          box.style.right = '14px'; box.style.bottom = '14px';
        } else if (UI_CFG.pos === 'remember') {
          try {
            const p = gmGet('__dsnf3_pos', null);
            if (p && typeof p.x === 'number' && typeof p.y === 'number') {
              box.style.left = Math.max(4, Math.min(p.x, window.innerWidth - 100)) + 'px';
              box.style.top = Math.max(8, Math.min(p.y, window.innerHeight - 60)) + 'px';
              box.style.right = 'auto'; box.style.bottom = 'auto';
            }
          } catch {}
        }
        requestAnimationFrame(clampPanel); // в любом случае — вписать в экран
      }
      if (!hideAll) renderSoon();
    };
    // хоткей Alt+Shift+D — скрыть/показать весь UI (не зависит от раскладки: e.code)
    window.addEventListener('keydown', (e) => {
      if (e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === 'KeyD') {
        e.preventDefault();
        uiHidden = !uiHidden;
        syncVisibility();
      }
    });
    document.addEventListener('fullscreenchange', syncVisibility);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) renderSoon(); });
    pill.onclick = () => { isOpen = true; setOpen(true); syncVisibility(); if (ROUTE.ok) startRoutePolling(); render(); };
    helpBtn.onclick = () => { showHelp = !showHelp; render(); };
    themeBtn.onclick = () => { theme = theme === 'auto' ? 'dark' : theme === 'dark' ? 'light' : 'auto'; try { gmSet(THEME_KEY, theme); } catch {} applyTheme(); };
    minBtn.onclick = () => { isOpen = false; setOpen(false); stopRoutePolling(); syncVisibility(); };
    reloadBtn.onclick = () => { saveNow(true); isOpen = true; setOpen(true); location.reload(); };
    modeBtn.onclick = () => { rootOnly = !rootOnly; modeBtn.textContent = rootOnly ? 'Корневые' : 'Поддомены'; render(); };
    clearBtn.onclick = () => {
      stopReq = true;
      if (CHB.busy || chbQueue.length) cancelChb();
      clearQueue();
      if (saveTimer) { clearTimeout(saveTimer); saveTimer = 0; }
      domains.clear(); info.clear(); hostLimitHit = false; lastSig = ''; dirtySave = false;
      const now = Date.now();
      sessionStart = now; // защита от воскрешения списка другой открытой вкладкой на pagehide
      gmSet(originKey(), { v: 2, clearedAt: now, t: now, hosts: [], st: {} });
      try { sessionStorage.removeItem(SKEY); } catch {}
      render();
    };
    let copyBtnTimer = 0;
    copyBtn.onclick = async () => {
      if (await copyText(getListText())) {
        copyBtn.textContent = 'Готово ✓';
        clearTimeout(copyBtnTimer);
        copyBtnTimer = setTimeout(() => { copyBtn.textContent = 'Список'; copyBtnTimer = 0; }, 1200);
      } else flashStatus('Не удалось скопировать список');
    };
    checkBtn.onclick = () => { checkAll(); };
    pauseBtn.onclick = () => {
      setPaused(!paused);
      pauseBtn.textContent = paused ? 'Продолжить' : 'Пауза';
      flashStatus(paused ? 'Сбор приостановлен' : 'Сбор возобновлён');
      render();
    };
    chbBtn.onclick = (e) => {
      let hosts;
      if (e && e.shiftKey) {
        hosts = [...domains.keys()].filter((h) => { const rec = domains.get(h); return !linkOnly || (rec && rec.net); });
        if (!hosts.length) { flashStatus('Нет доменов для регион-чека'); return; }
      } else {
        const h = String(location.hostname || '').toLowerCase();
        if (!h.includes('.') || ip2int(h) !== null || isPrivateHost(h)) {
          statusMsg = 'Регион-чек доступен только для публичных доменов';
          renderSoon(); setTimeout(() => { statusMsg = ''; renderSoon(); }, 6000); return;
        }
        hosts = [h];
      }
      let skipped = 0;
      for (const h of hosts) if (enqueueChb(h) === 'full') skipped++;
      if (skipped) flashStatus('Очередь регион-чека ограничена ' + CFG.limits.chbQueue + ' доменами');
      chbPump();
    };

    probBtn.onclick = () => {
      // копируем ВСЕ проблемные домены (без учёта поиска/группировки по корням)
      const hosts = [];
      for (const [h, rec] of domains) {
        if (linkOnly && !rec.net) continue;
        const s = info.get(h);
        if (!s || !s.status) continue;
        const blocked = !!s.status.blocked;
        const danger = !!(blocked && s.route && s.route.direct);
        if (blocked || danger) hosts.push(h);
      }
      const text = [...new Set(hosts)].sort((a, b) => getRoot(a).localeCompare(getRoot(b)) || a.localeCompare(b)).join('\n');
      if (!text) { flashStatus('Проблемных доменов нет — сначала нажмите «Проверить»'); return; }
      copyText(text).then((okk) => flashStatus(okk ? 'Скопировано проблемных: ' + hosts.length : 'Не удалось скопировать'));
    };

    tspuBtn.onclick = () => runTspuTest();

    btnGroup.append(reloadBtn, gearBtn, helpBtn, themeBtn, clearBtn, minBtn);
    actionRow.append(checkBtn, chbBtn, tspuBtn, copyBtn, probBtn, modeBtn, pauseBtn);
    box.append(header, actionRow, filters, searchIn, list, help, resBar, statusbar, routebar, settings);
    root.append(pill, box); // всё внутри закрытого Shadow DOM
    document.documentElement.append(uiHost);
    try {
      const p = gmGet('__dsnf3_pos', null);
      if (UI_CFG.pos === 'remember' && p && typeof p.x === 'number' && typeof p.y === 'number') {
        box.style.left = Math.max(4, Math.min(p.x, window.innerWidth - 100)) + 'px';
        box.style.top = Math.max(8, Math.min(p.y, window.innerHeight - 60)) + 'px';
        box.style.right = 'auto'; box.style.bottom = 'auto';
      }
    } catch {}
    syncVisibility();
    applyUiCfg();
    render();
    // никаких сетевых запросов при загрузке страницы: Clash API и echo-IP — только при открытии настроек
    renderSoon(); // дорисовать после restore и т.п.
  };

  // ────────────────── СТАРТ ──────────────────
  restore();
  addUrl(location.href);
  patchPage();
  if (isTop) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initUI, { once: true });
    else initUI();
  }
})();
