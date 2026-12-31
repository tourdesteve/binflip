// Thumbcrate's small server part, run by Cloudflare Pages at /api/discogs/*.
// It signs Discogs requests (OAuth 1.0a, HMAC-SHA1), because the app secret that signing needs can't be put in a web page.
// The browser then sends the signed request to Discogs itself. Don't send it from here instead: Discogs limits requests by
// IP address, all Cloudflare sites share theirs, and Discogs answers them with "too many requests" (found 2026-12-31).
//
//   GET  status         is this set up, and is someone signed in
//   GET  sign?p=/...    sign a read-only request for the signed-in person
//   GET  sign-login     sign-in step 1: ask Discogs for a request token
//   POST sign-access    sign-in step 2: swap the approved request token for access
//   POST session        remember that access in an encrypted cookie on the person's own device
//   POST logout         forget it
//   GET  callback       Discogs sends people back here
//
// Nothing is stored or logged here. Settings needed in Cloudflare: DISCOGS_KEY and DISCOGS_SECRET, from a Discogs developer app.

const API='https://api.discogs.com';
const SESSION='__Host-tc_discogs',YEAR=365*86400;
// Everything else, including anything that would change a collection, is refused.
const ALLOWED=[
  /^\/oauth\/identity$/,
  /^\/releases\/\d+$/,
  /^\/users\/[^/]+\/collection\/(folders|fields|value)$/,
  /^\/users\/[^/]+\/collection\/folders\/0\/releases$/
];
const QUERY=['page','per_page','sort','sort_order'];

const json=(body,status=200,headers={})=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store',...headers}});
const cookie=(value,age)=>`${SESSION}=${value}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
const readCookie=req=>(req.headers.get('Cookie')||'').split(/;\s*/).find(c=>c.startsWith(SESSION+'='))?.slice(SESSION.length+1)||'';
const text=v=>typeof v==='string'&&v.length>0&&v.length<=200;

/* ---- encrypted cookie ---- */
const enc=new TextEncoder();
async function aesKey(env){
  const raw=await crypto.subtle.digest('SHA-256',enc.encode('thumbcrate-cookie|'+env.DISCOGS_SECRET));
  return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
}
async function seal(env,data){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},await aesKey(env),enc.encode(JSON.stringify(data))));
  return btoa(String.fromCharCode(...iv,...ct)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function unseal(env,sealed){
  if(!sealed)return null;
  try{
    const b=Uint8Array.from(atob(sealed.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},await aesKey(env),b.slice(12))));
  }catch(e){return null}
}

/* ---- OAuth 1.0a signing: the signature fits one exact request and can't be turned back into the secret ---- */
const pct=v=>encodeURIComponent(v).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase());
async function signed(env,method,url,{token='',secret=''}={},extra={}){
  const u=new URL(url),p={...Object.fromEntries(u.searchParams),
    oauth_consumer_key:env.DISCOGS_KEY,oauth_nonce:crypto.randomUUID().replace(/-/g,''),oauth_signature_method:'HMAC-SHA1',
    oauth_timestamp:String(Math.floor(Date.now()/1000)),oauth_version:'1.0',...(token?{oauth_token:token}:{}),...extra};
  const q=Object.entries(p).map(([k,v])=>[pct(k),pct(v)]).sort((a,b)=>a[0]<b[0]?-1:1).map(e=>e.join('=')).join('&');
  const key=await crypto.subtle.importKey('raw',enc.encode(pct(env.DISCOGS_SECRET)+'&'+pct(secret)),{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const sig=await crypto.subtle.sign('HMAC',key,enc.encode([method,pct(u.origin+u.pathname),pct(q)].join('&')));
  return u.origin+u.pathname+'?'+q+'&oauth_signature='+pct(btoa(String.fromCharCode(...new Uint8Array(sig))));
}

export async function onRequest({request:req,env:given}){
  const env={DISCOGS_KEY:(given.DISCOGS_KEY||'').trim(),DISCOGS_SECRET:(given.DISCOGS_SECRET||'').trim()}; // pasted values can carry stray spaces
  const {origin,pathname,searchParams:q}=new URL(req.url),path=pathname.replace(/^\/api\/discogs\/?/,'');
  const ready=!!(env.DISCOGS_KEY&&env.DISCOGS_SECRET),call=req.method+' '+path;
  if(call==='GET callback'){
    const to=new URL('/',origin);to.searchParams.set('discogs','back');
    for(const k of ['oauth_token','oauth_verifier'])if(q.has(k))to.searchParams.set(k,q.get(k));
    return new Response(null,{status:302,headers:{Location:to.href,'Cache-Control':'no-store'}});
  }
  // Only Thumbcrate's own pages may ask for signatures.
  const site=req.headers.get('Sec-Fetch-Site');
  if(site&&site!=='same-origin')return json({message:'Not allowed.'},403);
  if(call==='POST logout')return json({ok:true},200,{'Set-Cookie':cookie('',0)});
  const session=ready?await unseal(env,readCookie(req)):null;
  if(call==='GET status')return json({ready,signedIn:!!session});
  if(!ready)return json({message:'Discogs isn’t set up on this copy of Thumbcrate.'},503);
  if(call==='GET sign-login')return json({url:await signed(env,'GET',API+'/oauth/request_token',{},{oauth_callback:origin+'/api/discogs/callback'})});
  if(call==='GET sign'){
    if(!session)return json({message:'Sign in with Discogs first.'},401);
    let u;try{u=new URL(API+(q.get('p')||''))}catch(e){}
    if(!u||u.origin!==API||!ALLOWED.some(a=>a.test(u.pathname)))return json({message:'Not found.'},404);
    [...u.searchParams.keys()].forEach(k=>{if(!QUERY.includes(k))u.searchParams.delete(k)});
    return json({url:await signed(env,'GET',u,session)});
  }
  if(call==='POST sign-access'||call==='POST session'){
    if(!(req.headers.get('Content-Type')||'').startsWith('application/json'))return json({message:'Not allowed.'},415);
    const b=await req.json().catch(()=>null);
    if(!text(b?.token)||!text(b?.secret))return json({message:'Something is missing.'},400);
    const access={token:b.token,secret:b.secret};
    if(path==='session')return json({ok:true},200,{'Set-Cookie':cookie(await seal(env,access),YEAR)});
    if(!text(b.verifier))return json({message:'Something is missing.'},400);
    return json({url:await signed(env,'POST',API+'/oauth/access_token',access,{oauth_verifier:b.verifier})});
  }
  return json({message:'Not found.'},404);
}
