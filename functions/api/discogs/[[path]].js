// Thumbcrate's small server part, run by Cloudflare Pages at /api/discogs/*.
// Discogs answers only requests that carry credentials, and the app secret can't be put in a web page, so this adds them.
//
//   GET  status    is the server set up, and who is signed in
//   GET  login     start "Sign in with Discogs" (OAuth 1.0a)
//   GET  callback  Discogs sends people back here
//   POST logout    forget the sign-in
//   GET  r/...     read-only Discogs requests, limited to the ones Thumbcrate makes
//
// Nothing is stored here. A person's sign-in is kept in an encrypted cookie on their own device.
// Settings needed in Cloudflare: DISCOGS_KEY and DISCOGS_SECRET, from a Discogs developer app.

const API='https://api.discogs.com';
const AGENT='Thumbcrate/1.0 +https://thumbcrate.com';
const SESSION='__Host-tc_discogs',PENDING='__Host-tc_pending';
const YEAR=365*86400;
// Everything else, including anything that would change a collection, is refused.
const ALLOWED=[
  /^releases\/\d+$/,
  /^users\/[^/]+\/collection\/(folders|fields|value)$/,
  /^users\/[^/]+\/collection\/folders\/0\/releases$/
];
const QUERY=['page','per_page','sort','sort_order'];

const json=(body,status=200,headers={})=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store',...headers}});
const cookie=(name,value,age)=>`${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
const readCookie=(req,name)=>(req.headers.get('Cookie')||'').split(/;\s*/).find(c=>c.startsWith(name+'='))?.slice(name.length+1)||'';
function home(origin,result,cookies=[]){
  const h=new Headers({Location:origin+'/?discogs='+result,'Cache-Control':'no-store'});
  cookies.forEach(c=>h.append('Set-Cookie',c));
  return new Response(null,{status:302,headers:h});
}

/* ---- encrypted cookies: the name is bound in, so one cookie can't stand in for the other ---- */
const enc=new TextEncoder();
async function aesKey(env){
  const raw=await crypto.subtle.digest('SHA-256',enc.encode('thumbcrate-cookie|'+env.DISCOGS_SECRET));
  return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
}
async function seal(env,name,data){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(name)},await aesKey(env),enc.encode(JSON.stringify(data))));
  return btoa(String.fromCharCode(...iv,...ct)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function unseal(env,name,text){
  if(!text)return null;
  try{
    const b=Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
    const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12),additionalData:enc.encode(name)},await aesKey(env),b.slice(12));
    return JSON.parse(new TextDecoder().decode(pt));
  }catch(e){return null}
}

/* ---- Discogs OAuth 1.0a, signed with PLAINTEXT over HTTPS as its docs describe ---- */
function oauthHeader(env,{token='',secret='',...extra}={}){
  const p={
    oauth_consumer_key:env.DISCOGS_KEY,
    oauth_nonce:crypto.randomUUID().replace(/-/g,''),
    oauth_signature:env.DISCOGS_SECRET+'&'+secret,
    oauth_signature_method:'PLAINTEXT',
    oauth_timestamp:String(Math.floor(Date.now()/1000)),
    ...(token?{oauth_token:token}:{}),...extra
  };
  return 'OAuth '+Object.entries(p).map(([k,v])=>`${k}="${encodeURIComponent(v)}"`).join(', ');
}
/* ---- signed links (OAuth HMAC-SHA1) ----
   Discogs counts requests by the address they come from, and Cloudflare's addresses are shared with countless other sites,
   so requests sent from here are refused as too many. Instead this signs one exact request and the person's own browser sends it.
   The signature can't be turned back into the secret, and it only fits that one address. */
const pct=v=>encodeURIComponent(v).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase());
async function signed(env,method,url,{token='',secret='',...extra}={}){
  const u=new URL(url),p={...Object.fromEntries(u.searchParams),
    oauth_consumer_key:env.DISCOGS_KEY,oauth_nonce:crypto.randomUUID().replace(/-/g,''),oauth_signature_method:'HMAC-SHA1',
    oauth_timestamp:String(Math.floor(Date.now()/1000)),oauth_version:'1.0',...(token?{oauth_token:token}:{}),...extra};
  delete p.user;
  const q=Object.entries(p).map(([k,v])=>[pct(k),pct(v)]).sort((a,b)=>a[0]<b[0]?-1:1).map(e=>e.join('=')).join('&');
  const key=await crypto.subtle.importKey('raw',enc.encode(pct(env.DISCOGS_SECRET)+'&'+pct(secret)),{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const sig=await crypto.subtle.sign('HMAC',key,enc.encode([method,pct(u.origin+u.pathname),pct(q)].join('&')));
  return u.origin+u.pathname+'?'+q+'&oauth_signature='+pct(btoa(String.fromCharCode(...new Uint8Array(sig))));
}
const ask=(url,auth,method='GET')=>fetch(url,{method,headers:{Authorization:auth,'User-Agent':AGENT,Accept:'application/json'}});

async function login(env,origin){
  const r=await ask(API+'/oauth/request_token',oauthHeader(env,{oauth_callback:origin+'/api/discogs/callback'}));
  if(!r.ok)return home(origin,'error');
  const p=new URLSearchParams(await r.text()),token=p.get('oauth_token'),secret=p.get('oauth_token_secret');
  if(!token||!secret)return home(origin,'error');
  return new Response(null,{status:302,headers:{
    Location:'https://www.discogs.com/oauth/authorize?oauth_token='+encodeURIComponent(token),
    'Set-Cookie':cookie(PENDING,await seal(env,PENDING,{token,secret}),900),'Cache-Control':'no-store'}});
}
async function callback(env,origin,req,q){
  const done=cookie(PENDING,'',0),token=q.get('oauth_token'),verifier=q.get('oauth_verifier');
  if(!token||!verifier)return home(origin,'cancelled',[done]);
  const pending=await unseal(env,PENDING,readCookie(req,PENDING));
  if(!pending||pending.token!==token)return home(origin,'error',[done]); // not started from this browser
  const r=await ask(API+'/oauth/access_token',oauthHeader(env,{token,secret:pending.secret,oauth_verifier:verifier}),'POST');
  if(!r.ok)return home(origin,'error',[done]);
  const p=new URLSearchParams(await r.text()),access={token:p.get('oauth_token'),secret:p.get('oauth_token_secret')};
  if(!access.token||!access.secret)return home(origin,'error',[done]);
  const me=await ask(API+'/oauth/identity',oauthHeader(env,access));
  const user=me.ok?(await me.json()).username:'';
  if(!user)return home(origin,'error',[done]);
  return home(origin,'ok',[done,cookie(SESSION,await seal(env,SESSION,{...access,user}),YEAR)]);
}

async function read(ctx,path,q,session){
  if(!ALLOWED.some(a=>a.test(path)))return json({message:'Not found.'},404);
  const url=new URL(API+'/'+path);
  QUERY.forEach(k=>{if(q.has(k))url.searchParams.set(k,q.get(k))});
  // Release pages are the same for everyone, so share them for an hour. Collections are never stored here.
  const shared=path.startsWith('releases/')?new Request('https://thumbcrate.com/__cache/'+path):null;
  if(shared){const hit=await caches.default.match(shared);if(hit)return new Response(hit.body,{headers:{'Content-Type':'application/json','Cache-Control':'no-store'}})}
  const auth=session&&!shared?oauthHeader(ctx.env,session):`Discogs key=${ctx.env.DISCOGS_KEY}, secret=${ctx.env.DISCOGS_SECRET}`;
  const r=await ask(url,auth),body=await r.text();
  if(shared&&r.ok)ctx.waitUntil(caches.default.put(shared,new Response(body,{headers:{'Content-Type':'application/json','Cache-Control':'public, max-age=3600'}})));
  return new Response(body,{status:r.status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
}

export async function onRequest(ctx){
  const {request:req,env}=ctx,{origin,pathname,searchParams:q}=new URL(req.url);
  const path=pathname.replace(/^\/api\/discogs\/?/,''),ready=!!(env.DISCOGS_KEY&&env.DISCOGS_SECRET);
  const site=req.headers.get('Sec-Fetch-Site'),own=!site||site==='same-origin';
  try{
    if(path==='logout'&&req.method==='POST'){
      if(!own)return json({message:'Not allowed.'},403);
      return json({ok:true},200,{'Set-Cookie':cookie(SESSION,'',0)});
    }
    if(req.method!=='GET')return json({message:'Not allowed.'},405);
    if(path==='login')return ready?await login(env,origin):home(origin,'error');
    if(path==='callback')return ready?await callback(env,origin,req,q):home(origin,'error');
    if(!own)return json({message:'Not allowed.'},403); // other websites can't use Thumbcrate's Discogs access
    const session=ready?await unseal(env,SESSION,readCookie(req,SESSION)):null;
    if(path==='status')return json({ready,user:session?.user||null});
    if(!ready)return json({message:'Discogs isn’t set up on this copy of Thumbcrate.'},503);
    if(path==='sign-login')return json({url:await signed(env,'GET',API+'/oauth/request_token',{oauth_callback:origin+'/api/discogs/callback'})});
    if(path==='sign'){
      const u=new URL(API+'/'+(q.get('p')||'').replace(/^\//,'')),to=u.pathname.slice(1);
      if(u.origin!==API||!ALLOWED.some(a=>a.test(to)))return json({message:'Not found.'},404);
      [...u.searchParams.keys()].forEach(k=>{if(!QUERY.includes(k))u.searchParams.delete(k)});
      return json({url:await signed(env,'GET',u,session||{})});
    }
    if(path.startsWith('r/'))return await read(ctx,path.slice(2),q,session);
    return json({message:'Not found.'},404);
  }catch(e){
    return path==='login'||path==='callback'?home(origin,'error'):json({message:'Couldn’t reach Discogs. Try again in a moment.'},502);
  }
}
