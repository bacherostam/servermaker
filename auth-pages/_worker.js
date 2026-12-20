// SERMAKE OAuth callback relay. Never receives an access token, API token, or PKCE verifier.
// D1 binding AUTH_DB must exist. Code pickup is authenticated and atomic.
const ENTROPY = /^[A-Za-z0-9_-]{43}$/;
const TTL = 600;
const headers = {
  'Cache-Control': 'no-store, max-age=0',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};
function json(data, status=200) { return new Response(JSON.stringify(data), {status, headers: {...headers, 'Content-Type':'application/json; charset=utf-8'}}); }
function page(title, message, status=200, ok=false) {
  return new Response(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SERMAKE · ${title}</title><style>
  :root{color-scheme:dark;font-family:system-ui,-apple-system,sans-serif;background:#0a101c;color:#e5edf7}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at 50% 0%,#18334b 0%,transparent 60%)}main{width:min(100%,500px);background:#101b2c;border:1px solid #263850;border-radius:20px;padding:35px;box-shadow:0 24px 80px #0005}.brand{display:flex;align-items:center;gap:12px;font-weight:800;letter-spacing:.13em}.logo{background:#1d443e;color:#73e8b3;border-radius:9px;padding:9px;font:700 19px monospace}hr{border:0;border-top:1px solid #263850;margin:27px 0}.status{display:inline-block;background:${ok?'#143b30':'#263850'};color:${ok?'#73e8b3':'#a6c4df'};padding:6px 12px;border-radius:20px;font-size:12px;font-weight:700;letter-spacing:.03em}h1{font-size:30px;line-height:1.13;letter-spacing:-.04em;margin:19px 0 12px}p{color:#a7b9cd;line-height:1.65;margin:0}footer{margin-top:24px;font-size:12px;color:#7e94af}a{color:#95d8ff;text-decoration:none}a:hover{text-decoration:underline}</style></head><body><main><div class="brand"><span class="logo">&gt;_</span> SERMAKE</div><hr><span class="status">${ok?'AUTHORIZATION RECEIVED':'CLOUDFLARE CONNECTION'}</span><h1>${title}</h1><p>${message}</p><footer>OAuth authorization takes place on Cloudflare. This service never requests your password or retains API tokens.<br><br><a href="https://github.com/bacherostam/servermaker">View SERMAKE source</a></footer></main></body></html>`,{status,headers:{...headers,'Content-Type':'text/html; charset=utf-8'}});
}
async function sha(s) { return [...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))].map(x=>x.toString(16).padStart(2,'0')).join(''); }
async function body(req) {
  if ((req.headers.get('Content-Type')||'').split(';')[0]!=='application/json') throw new Error('bad input');
  if (Number(req.headers.get('Content-Length')||0)>4096) throw new Error('bad input');
  const reader=req.body?.getReader(); if(!reader) throw new Error('bad input');
  let length=0, chunks=[]; while(true){ const {done,value}=await reader.read(); if(done)break; length+=value.byteLength; if(length>4096){await reader.cancel(); throw new Error('bad input');}chunks.push(value); }
  const bytes=new Uint8Array(length); let off=0; for(const chunk of chunks){bytes.set(chunk,off);off+=chunk.byteLength;}return JSON.parse(new TextDecoder().decode(bytes));
}
export default {async fetch(req,env){
  const url = new URL(req.url), path=url.pathname, now=Math.floor(Date.now()/1000);
  if (req.method==='GET' && path==='/') return page('Connect your server','Start SERMAKE in your server terminal. It will open an official Cloudflare authorization link; return here only through that flow.');
  if (!env.AUTH_DB) return path.startsWith('/api/')?json({error:'not_configured'},503):page('Setup in progress','The authorization service is not ready yet.',503);
  const db=env.AUTH_DB;
  try {
    if(req.method==='POST' && path==='/api/session') {
      let b; try{b=await body(req);}catch{return json({error:'invalid_request'},400);}
      if(!b||!ENTROPY.test(b.state)||typeof b.poll_hash!=='string'||!/^[a-f0-9]{64}$/.test(b.poll_hash))return json({error:'invalid_request'},400);
      // Global bounded storage; per-IP rate limit using a short-lived hashed identifier.
      const actor=await sha((req.headers.get('CF-Connecting-IP')||'unknown')+':'+Math.floor(now/TTL));
      await db.prepare('DELETE FROM sessions WHERE expires <= ?').bind(now).run();
      const row=await db.prepare(`INSERT INTO sessions(state_hash,poll_hash,expires,actor) SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM sessions)<3000 AND (SELECT COUNT(*) FROM sessions WHERE actor=?)<8 ON CONFLICT(state_hash) DO NOTHING RETURNING state_hash`).bind(await sha(b.state),b.poll_hash,now+TTL,actor,actor).first();
      return row?json({status:'pending',expires_in:TTL},201):json({error:'session_limit_or_conflict'},429);
    }
    if(req.method==='GET' && path==='/callback') {
      const state=url.searchParams.get('state')||'', code=url.searchParams.get('code')||'', error=url.searchParams.get('error');
      if(!ENTROPY.test(state)||(!error&&(!code||code.length>2048||!/^[\x21-\x7e]+$/.test(code))))return page('Invalid authorization','Restart the connection from your terminal.',400);
      const result=JSON.stringify(error?{error:'authorization_denied'}:{code});
      const row=await db.prepare('UPDATE sessions SET result=? WHERE state_hash=? AND expires>? AND result IS NULL RETURNING state_hash').bind(result,await sha(state),now).first();
      if(!row)return page('Session expired','This authorization session is no longer available. Restart from your terminal.',410);
      return error?page('Authorization declined','Return to your terminal to retry or use a manual API token.',200):page('Return to your terminal','Cloudflare returned an authorization code. SERMAKE will now verify it and finish the connection on your server. You can close this tab.',200,true);
    }
    if(req.method==='POST' && path==='/api/poll') {
      let b; try{b=await body(req);}catch{return json({error:'invalid_request'},400);}
      if(!b||!ENTROPY.test(b.state)||!ENTROPY.test(b.poll_secret))return json({error:'invalid_request'},400);
      const state=await sha(b.state), poll=await sha(b.poll_secret);
      const row=await db.prepare('DELETE FROM sessions WHERE state_hash=? AND poll_hash=? AND expires>? AND result IS NOT NULL RETURNING result').bind(state,poll,now).first();
      if(row)return json({status:'complete',...JSON.parse(row.result)});
      const pending=await db.prepare('SELECT 1 AS pending FROM sessions WHERE state_hash=? AND poll_hash=? AND expires>?').bind(state,poll,now).first();
      return pending?json({status:'pending'}):json({error:'expired_or_invalid_session'},404);
    }
    return json({error:'not_found'},404);
  }catch{return path.startsWith('/api/')?json({error:'service_unavailable'},503):page('Connection unavailable','Return to your terminal and try again later.',503);}
}};
