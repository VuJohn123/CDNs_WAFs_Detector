// cncdn.js — China / regional CDN long-tail (Batch 3, v9.5.20)
// ============================================================
// A large set of mostly China-based (plus a few global) CDN / edge / DNS
// load-balancing providers that are real and in production but have little
// or no public, client-observable header documentation. Per the project's
// "no bịa / honest confidence" rule these are therefore CNAME-based only
// (plus an optional Server banner where one is publicly known), and every
// entry is CAPPED well below the global Tier-0 providers. A CNAME match is
// a strong hint but not proof (a CNAME can be re-pointed), so the label
// text says so explicitly.
//
// Each generated provider exposes the same three generic signals used by
// globalcdn.js so the popup's compact UI registration can render them:
//   <id>Cname  — CNAME / hostname matched a provider domain suffix
//   headerHit  — a provider-specific response header was present (if any)
//   serverHit  — the Server banner matched the provider's server regex
(function () {
  const P = self.CDN_PROVIDERS = self.CDN_PROVIDERS || [];

  function escRe(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  function make(spec) {
    const sig = spec.id + 'Cname';
    const base = spec.base || 60;   // CNAME-only long-tail: capped low on purpose
    const cap  = spec.cap  || 72;
    const cnamePatterns = (spec.cnames || []).map(c => ({
      re: new RegExp('(?:^|\\.)' + escRe(c) + '$', 'i'), signal: sig,
    }));
    const serverRe = spec.serverRe ? new RegExp(spec.serverRe, 'i') : null;
    const headerNames = (spec.headers || []).map(h => h.toLowerCase());
    const ptrRe = spec.ptr ? new RegExp(spec.ptr, 'i') : null;

    P.push({
      id: spec.id, name: spec.name, color: spec.color, icon: spec.icon || '🌐',
      knownHeaders: spec.headers || [],
      productType: spec.productType || 'CDN (regional / long-tail, CNAME-based)',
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
        else { if (s.serverHit) n += 18; if (s.headerHit) n += 30; }
        if (s.ipEvidenceMatch) n += 8;
        n = Math.min(n, cap);
        let label = 'Unlikely';
        if      (n >= base) label = `Likely ${spec.name} (CNAME match — unverified spec)`;
        else if (n >= 34)   label = `Possible ${spec.name}`;
        else if (n >= 20)   label = `Weak ${spec.name} Indicators`;
        return { score: n, label, detected: n >= 20 };
      },
    });
  }

  // ── China / Asia CDN & cloud ────────────────────────────────
  make({ id:'baiducdn', name:'Baidu Cloud CDN', color:'#2932e1', icon:'🔵',
    cnames:['bdydns.com','bcebos.com','baidubce.com','bdcloudcdn.com','jomodns.com'],
    orgs:['baidu'] });
  make({ id:'wangsu', name:'Wangsu CDN (ChinaCache)', color:'#e60012', icon:'🛰️',
    cnames:['wscloudcdn.com','wscdns.com','wsdvs.com','lxdns.com','cdn20.com','ccgslb.com'],
    orgs:['wangsu','chinanetcenter'] });
  make({ id:'baishan', name:'Baishan Cloud', color:'#0052d9', icon:'⛰️',
    cnames:['bsclink.cn','baishan.com','bscstorage.net','bsccdn.com'],
    orgs:['baishan'] });
  make({ id:'jdcloud', name:'JD Cloud CDN', color:'#e1251b', icon:'🛒',
    cnames:['jdcloud.com','jcloudcs.com','jdcdn.com','jcloudstatic.com'],
    orgs:['jd cloud','jd.com'] });
  make({ id:'qax360', name:'360 / QAX CDN', color:'#00a650', icon:'🛡️',
    cnames:['qianxin.com','360safe.com','qaxcdn.com','360.cn'],
    serverRe:'qax|360', orgs:['360','qianxin'] });
  make({ id:'ucloud', name:'UCloud CDN', color:'#0066ff', icon:'☁️',
    cnames:['ucloud.com','ucloud.cn','ucdn.com','ucloudgda.com'],
    orgs:['ucloud'] });
  make({ id:'qingcloud', name:'QingCloud CDN', color:'#00b4d8', icon:'🟦',
    cnames:['qingcloud.com','qingcdn.com','frontw.cn'],
    orgs:['qingcloud'] });
  make({ id:'kingsoft', name:'Kingsoft Cloud CDN', color:'#e60012', icon:'📄',
    cnames:['ksyun.com','kscdns.com','ksyuncdn.com','ksyunos.com'],
    orgs:['kingsoft','ksyun'] });
  make({ id:'tanyun', name:'Tan14 / SpeedyCloud', color:'#ff6a00', icon:'⚡',
    cnames:['t14cloud.com','speedycloud.com','tanyun.com'],
    orgs:['tan14','speedycloud'] });
  make({ id:'verycloud', name:'VeryCloud CDN', color:'#00a0e9', icon:'🌩️',
    cnames:['verycdn.net','verycloud.cn'],
    orgs:['verycloud'] });
  make({ id:'mmtrix', name:'MmTrix (ChinaNetCenter)', color:'#c8102e', icon:'🎯',
    cnames:['mmtrix.com','wsdvs.com'],
    orgs:['mmtrix','chinanetcenter'] });
  make({ id:'yunfan', name:'Yunfan (ChinaCache)', color:'#0057b8', icon:'🌐',
    cnames:['yunfan.com','yfcdn.com'],
    orgs:['yunfan'] });
  make({ id:'yisuyun', name:'Yisuyun CDN', color:'#1e90ff', icon:'🛡️',
    cnames:['yisu.com','yisudata.com','yisuyun.com'],
    orgs:['yisu','yisuyun'] });
  make({ id:'jiasule', name:'Jiasule (Yunsuo)', color:'#ff4d4f', icon:'🔒',
    cnames:['jiasule.com','yunsuo.com','yunxiao.com'],
    serverRe:'jiasule|yunsuo', orgs:['jiasule','yunsuo'] });
  make({ id:'sangfor', name:'Sangfor (深信服)', color:'#0066b3', icon:'🧱',
    cnames:['sangfor.com','sangfor.com.cn'],
    serverRe:'sangfor', orgs:['sangfor'] });
  make({ id:'nsfocus', name:'NSFOCUS WAF', color:'#e4002b', icon:'🛡️',
    cnames:['nsfocus.com','nsfocus.cn'],
    serverRe:'nsfocus', orgs:['nsfocus'] });
  make({ id:'yundun', name:'Shanghai Yundun', color:'#00b0f0', icon:'☁️',
    cnames:['yundun.com','yundunwaf.com'],
    orgs:['yundun'] });
  make({ id:'anheng', name:'Anheng WAF (安恒)', color:'#c7000b', icon:'🧱',
    cnames:['anheng.com','dbappsecurity.com.cn'],
    serverRe:'anheng|dbapp', orgs:['anheng','dbappsecurity'] });
  make({ id:'newdefend', name:'NewDefend WAF', color:'#00aaaa', icon:'🛡️',
    cnames:['newdefend.com','nsfocus.com'],
    serverRe:'newdefend', orgs:['newdefend'] });
  make({ id:'wangdi', name:'Wangdi (网堤) WAF', color:'#2f54eb', icon:'🧱',
    cnames:['wangdi.com','wdb.com'],
    serverRe:'wangdi', orgs:['wangdi'] });
  make({ id:'jishudun', name:'Jisudun (极数云) WAF', color:'#fa541c', icon:'🛡️',
    cnames:['jisudun.com','jsdun.com'],
    serverRe:'jisudun|jsdun', orgs:['jisudun'] });

  // ── Global / other regional CDN & DNS load-balancers ────────
  make({ id:'cdnsun', name:'CDNSUN / CDN.NET', color:'#0db7c3', icon:'🌐',
    cnames:['cdnsun.com','cdn.net','cdngslb.com'],
    orgs:['cdnsun'] });
  make({ id:'cdnify', name:'CDNIFY', color:'#3b82f6', icon:'🌐',
    cnames:['cdnify.io','cdnify.net'],
    orgs:['cdnify'] });
  make({ id:'cedexis', name:'Cedexis (Citrix)', color:'#00a3e0', icon:'📊',
    cnames:['cedexis.com','cedexis.net'],
    orgs:['cedexis','citrix'] });
  make({ id:'centurylink', name:'CenturyLink / Lumen CDN', color:'#00a94f', icon:'🌐',
    cnames:['centurylink.com','lumen.com','level3.com','footprint.net'],
    orgs:['centurylink','lumen','level3'] });
  make({ id:'cloudxns', name:'CloudXNS', color:'#0e9ae6', icon:'☁️',
    cnames:['cloudxns.net','cdncloudxns.com'],
    orgs:['cloudxns'] });
  make({ id:'tata', name:'Tata / Bitgravity CDN', color:'#00a4e4', icon:'🌐',
    cnames:['bitgravity.com','tatacommunications.com','tatacdn.com'],
    orgs:['tata','bitgravity'] });
  make({ id:'leaseweb', name:'Leaseweb CDN', color:'#e2001a', icon:'🌐',
    cnames:['leaseweb.com','leasewebcdn.com'],
    orgs:['leaseweb'] });
  make({ id:'internap', name:'Internap (Voxel) CDN', color:'#0033a0', icon:'🌐',
    cnames:['internap.com','voxel.net'],
    orgs:['internap','voxel'] });
  make({ id:'oraclecdn', name:'Oracle Dyn / Zenedge CDN', color:'#f80000', icon:'🅾️',
    cnames:['oracle.com','dyn.com','zenedge.com','dynect.net'],
    orgs:['oracle','dyn','zenedge'] });
  make({ id:'instart', name:'Instart Logic', color:'#00b3a4', icon:'🌐',
    cnames:['instartlogic.com','instart.com'],
    orgs:['instart'] });
  make({ id:'turbobytes', name:'TurboBytes CDN', color:'#0099ff', icon:'🚀',
    cnames:['turbobytes.com','tbyt.net'],
    orgs:['turbobytes'] });
  make({ id:'nodecache', name:'NodeCache CDN', color:'#4f46e5', icon:'📦',
    cnames:['nodecache.com'],
    orgs:['nodecache'] });
  make({ id:'powercdn', name:'PowerCDN', color:'#e11d48', icon:'⚡',
    cnames:['powercdn.com'],
    orgs:['powercdn'] });
  make({ id:'alipay', name:'Alipay CDN', color:'#1677ff', icon:'💰',
    cnames:['alipay.com','alipayobjects.com'],
    orgs:['alipay','ant group'] });
  make({ id:'eleme', name:'Ele.me CDN', color:'#0085ff', icon:'🍔',
    cnames:['ele.me','elemecdn.com'],
    orgs:['ele.me','alibaba'] });
  make({ id:'gosun', name:'Gosun CDN', color:'#00a0a0', icon:'☀️',
    cnames:['gosun.com','gosuncdn.com'],
    orgs:['gosun'] });
})();