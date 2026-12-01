// globalcdn.js — Regional / global CDN & edge providers (Batch 2, v9.5.20)
// ============================================================
// A compact, factory-driven set of CDN/edge providers that expose at least
// one client-observable header or a documented CNAME target. Each entry is
// capped below the "global Tier-0" providers (Cloudflare/Akamai/Fastly) to
// reflect that these are lower-coverage / regional networks.
//
// Every generated provider exposes two generic signals:
//   <id>Cname  — the domain's CNAME (or the domain itself) matched a suffix
//   headerHit  — at least one provider-specific response header was present
//   serverHit  — the Server banner matched the provider's server regex
// Signals are intentionally conservative: a single shared header name is
// never enough for a confident verdict on its own.
(function () {
  const P = self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];

  function escRe(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  function make(spec) {
    const sig = spec.id + 'Cname';
    const base = spec.base || 72;
    const cap = spec.cap || 88;
    const cnamePatterns = (spec.cnames || []).map(c => ({
      re: new RegExp('(?:^|\\.)' + escRe(c) + '$', 'i'), signal: sig,
    }));
    const serverRe = spec.serverRe ? new RegExp(spec.serverRe, 'i') : null;
    const headerNames = (spec.headers || []).map(h => h.toLowerCase());
    const ptrRe = spec.ptr ? new RegExp(spec.ptr, 'i') : null;

    P.push({
      id: spec.id, name: spec.name, color: spec.color, icon: spec.icon || '🌐',
      knownHeaders: spec.headers || [],
      productType: spec.productType || 'CDN / edge network',
      ipConfig: null,

      freshSignals: () => ({
        [sig]: false, headerHit: false, serverHit: false,
        dnsShortTtl: false, dnsVeryShortTtl: false, timingAnomaly: false,
        meta: {},
      }),

      extract(res, body, s) {
        if (serverRe && serverRe.test(res.headers.get('server') || '')) s.serverHit = true;
        if (headerNames.length) {
          const keys = Array.from(res.headers.keys()).map(k => k.toLowerCase());
          if (headerNames.some(h => keys.includes(h))) s.headerHit = true;
        }
      },

      probes: [],
      cnamePatterns,
      ptrPatterns: ptrRe ? [{ re: ptrRe, signal: sig }] : [],
      orgNames: spec.orgs || [spec.name.toLowerCase()],
      mxPatterns: [],
      extractCookies() {},

      score(s) {
        let n = 0;
        if (s[sig]) n = Math.max(n, base);
        if (s.serverHit && s.headerHit) n = Math.max(n, base);
        else { if (s.serverHit) n += 25; if (s.headerHit) n += 40; }
        if (s.ipEvidenceMatch) n += 10;
        n = Math.min(n, cap);
        let label = 'Unlikely';
        if      (n >= base) label = `Likely ${spec.name} (CNAME/header match)`;
        else if (n >= 40)   label = `Possible ${spec.name}`;
        else if (n >= 22)   label = `Weak ${spec.name} Indicators`;
        return { score: n, label, detected: n >= 22 };
      },
    });
  }

  make({ id:'edgenext', name:'EdgeNext / ChinaCache', color:'#00a4ff', icon:'🌐',
    cnames:['edgenext.com','edgenextcname.com','bcdnx.com','chinacache.net','ccgslb.com','ccgslb.net','xgslb.net','c3cache.net'],
    serverRe:'EdgeNext|ChinaCache', headers:['powered-by-edgenext','powered-by-chinacache'],
    ptr:'edgenext\\.com$|chinacache\\.net$', orgs:['edgenext','chinacache'] });

  make({ id:'cdnetworks', name:'CDNetworks', color:'#0057b8', icon:'🌍',
    cnames:['cdnetworks.net','cdngc.com','panthercdn.com','gccdn.com','pwcdn.com','cdnga.net','cdnnetworks.com'],
    serverRe:'PWS|ChinaNetCenter', headers:['x-ws-request-id','x-hello-human'],
    ptr:'cdnetworks\\.net$|gccdn\\.com$', orgs:['cdnetworks','chinanetcenter'] });

  make({ id:'huaweicloud', name:'Huawei Cloud CDN', color:'#cf0a2c', icon:'📱',
    cnames:['huaweicloud.com','cdnhwc.com','cdnhwc1.com','cdnhwc2.com','cdnhwc3.com','hcdn.cn','huaweisafedns.cn'],
    serverRe:'HuaweiCloud', headers:['x-hw-request-id','x-obs-request-id','x-h-cache-status','x-ccdn-req-id'],
    ptr:'huaweicloud\\.com$', orgs:['huawei'] });

  make({ id:'ovhcloud', name:'OVHcloud CDN', color:'#123e6d', icon:'🐹',
    cnames:['ovh.net','ovhcloud.com'],
    serverRe:'', headers:['x-cdn-pop','x-iplb-request-id','x-cdn-pop-ip'],
    ptr:'ovh\\.net$', orgs:['ovh'] });

  make({ id:'stackcdn', name:'StackCDN', color:'#00a3a3', icon:'📦',
    cnames:['stackcdn.com'],
    serverRe:'', headers:['x-provided-by','x-cdn-cache-status','x-origin-cache-status'],
    orgs:['stackpath','stackcdn'] });

  make({ id:'medianova', name:'Medianova', color:'#ff6600', icon:'🚀',
    cnames:['mncdn.com','mncdn.net'],
    serverRe:'MNCDN', headers:['x-mnrequest-id','x-mserver','x-origin-server'],
    ptr:'mncdn\\.com$', orgs:['medianova'] });

  make({ id:'cachefly', name:'CacheFly', color:'#e30000', icon:'✈️',
    cnames:['cachefly.net','instantcdn.net'],
    serverRe:'CFS', headers:['x-cf-reqid','x-cf1','x-cf-tsc'],
    ptr:'cachefly\\.net$', orgs:['cachefly'] });

  make({ id:'belugacdn', name:'BelugaCDN', color:'#0099cc', icon:'🐋',
    cnames:['belugacdn.com'],
    serverRe:'NuCDN', headers:['x-beluga-cache-status','x-beluga-node','x-beluga-trace'],
    orgs:['belugacdn'] });

  make({ id:'qiniu', name:'Qiniu Cloud', color:'#0066ff', icon:'🐧',
    cnames:['qiniudns.com','qbox.me','qiniu.com','qncdn.com','clouddn.com','qiniucdn.com','qnssl.com'],
    serverRe:'', headers:['x-qnm-cache','x-qiniu-zone','x-reqid','x-m-reqid'],
    ptr:'qiniu\\.com$', orgs:['qiniu'] });

  make({ id:'upyun', name:'UpYun', color:'#ff5500', icon:'☁️',
    cnames:['aicdn.com','upai.com','upyun.com'],
    serverRe:'', headers:['x-upyun-width','x-upyun-height','x-upyun-frames'],
    orgs:['upyun','upai'] });

  make({ id:'wovn', name:'Wovn.io', color:'#6c5ce7', icon:'🌐',
    cnames:['wovn.io'],
    serverRe:'', headers:['x-wovn-cache','x-wovn-surrogate-key'],
    orgs:['wovn'] });

  make({ id:'siteground', name:'SiteGround CDN', color:'#ff6600', icon:'🟠',
    cnames:['siteground.com','sgcdn.com'],
    serverRe:'', headers:['x-sg-cdn','x-ce'],
    orgs:['siteground'] });

  make({ id:'vergecloud', name:'VergeCloud', color:'#00aaff', icon:'🌩️',
    cnames:['vergecloud.com'],
    serverRe:'vergecloud', headers:['x-served-by'],
    orgs:['vergecloud'] });

  make({ id:'zenlayer', name:'Zenlayer', color:'#e8491d', icon:'⚡',
    cnames:['zenlayer.com','fastecn.com','ogslb.com','uxengine.net','zenlogic.net'],
    serverRe:'^Zen(?:/|$)', headers:['hittype','x-tiggee'],
    orgs:['zenlayer'] });

  make({ id:'melbicom', name:'Melbicom (Swifty)', color:'#c0392b', icon:'🌐',
    cnames:['swiftycdn.com'],
    serverRe:'', headers:['x-swifty-cache-status','x-swifty-node'],
    orgs:['melbicom','swifty'] });

  make({ id:'statecloud', name:'State Cloud CDN', color:'#2c3e50', icon:'🏛️',
    cnames:['ctcdn.com','cdn-ct.com'],
    serverRe:'', headers:['ctl-cache-status','x-ct-request-id'],
    orgs:['state cloud','ctcdn'] });

  make({ id:'hinet', name:'HiNet CDN', color:'#e2231a', icon:'🇹🇼',
    cnames:['cdn.hinet.net'],
    serverRe:'HiNetCDN', headers:[],
    orgs:['hinet','chunghwa'] });

  make({ id:'swiftserve', name:'SwiftServe CDN', color:'#0077bb', icon:'🏎️',
    cnames:['swiftserve.com','swiftserve.net'],
    serverRe:'', headers:['x-cache'],
    orgs:['swiftserve'] });

  make({ id:'aem', name:'Adobe Experience Manager', color:'#e60000', icon:'🅰️',
    cnames:['adobeaemcloud.com','aemcloud.net'],
    serverRe:'', headers:['x-dispatcher','x-vhost'],
    productType:'CMS / edge dispatcher (not a CDN)',
    orgs:['adobe'] });

  make({ id:'bilibili', name:'Bilibili CDN', color:'#fb7299', icon:'📺',
    cnames:['biliapi.com','hdslb.com','hdslb.net','bilicdn1.com'],
    serverRe:'', headers:[], orgs:['bilibili'] });

  make({ id:'netease', name:'NetEase Cloud CDN', color:'#c20000', icon:'🎵',
    cnames:['126.net','163jiasu.com'],
    serverRe:'', headers:[], orgs:['netease','163'] });

  make({ id:'meituan', name:'Meituan Cloud CDN', color:'#ffd100', icon:'🛵',
    cnames:['msscdn.com','sankuai.com'],
    serverRe:'', headers:[], orgs:['meituan','sankuai'] });

  make({ id:'sina', name:'Sina Cloud CDN', color:'#e6162d', icon:'📰',
    cnames:['sinacdn.com','sinasws.com','sinaedge.com','sinajs.cn'],
    serverRe:'', headers:[], orgs:['sina'] });

  make({ id:'21vianet', name:'21Vianet CDN', color:'#0066b3', icon:'🔷',
    cnames:['21cvcdn.com','okcdn.com','okglb.com','21vianet.com.cn'],
    serverRe:'', headers:[], orgs:['21vianet'] });

  make({ id:'ctyun', name:'CTYun CDN', color:'#0a4d8c', icon:'☁️',
    cnames:['ctyunapi.cn','ctdns.cn','ctxcdn.cn'],
    serverRe:'', headers:[], orgs:['ctyun','ct10086'] });

  make({ id:'chinamaincloud', name:'China Maincloud CDN', color:'#1e90ff', icon:'☁️',
    cnames:['cnispgroup.com','chinamaincloud.com','mmycdn.cn'],
    serverRe:'', headers:[], orgs:['maincloud'] });
})();