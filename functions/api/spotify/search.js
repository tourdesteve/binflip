// Finds albums on Spotify for people who haven't connected a Spotify account, so Spotify's own player can be shown in Thumbcrate.
// GET /api/spotify/search        is this set up
// GET /api/spotify/search?q=...  up to 10 matching albums
// Uses the app's own access (client credentials), so nobody's Spotify account is involved and nothing is stored.
// Settings needed in Cloudflare: SPOTIFY_CLIENT_ID and SPOTIFY_CLIENT_SECRET, from a Spotify developer app.

const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
let held={token:'',until:0};
async function appToken(env){
  if(held.token&&Date.now()<held.until)return held.token;
  const r=await fetch('https://accounts.spotify.com/api/token',{method:'POST',body:new URLSearchParams({grant_type:'client_credentials'}),
    headers:{Authorization:'Basic '+btoa(env.SPOTIFY_CLIENT_ID.trim()+':'+env.SPOTIFY_CLIENT_SECRET.trim())}});
  if(!r.ok){const e=await r.json().catch(()=>({}));console.log('Spotify token refused',r.status,e.error);return Promise.reject({refused:r.status+' '+String(e.error||'').slice(0,40)})}
  const j=await r.json();
  held={token:j.access_token,until:Date.now()+(j.expires_in-120)*1000};
  return held.token;
}
export async function onRequestGet({request,env}){
  const site=request.headers.get('Sec-Fetch-Site');
  if(site&&site!=='same-origin')return json({message:'Not allowed.'},403);
  const ready=!!(env.SPOTIFY_CLIENT_ID&&env.SPOTIFY_CLIENT_SECRET),q=(new URL(request.url).searchParams.get('q')||'').trim();
  if(!q)return json({ready});
  if(!ready)return json({message:'Spotify isn’t set up on this copy of Thumbcrate.'},503);
  if(q.length>250)return json({message:'Not found.'},400);
  try{
    const r=await fetch('https://api.spotify.com/v1/search?type=album&limit=10&q='+encodeURIComponent(q),{headers:{Authorization:'Bearer '+await appToken(env)}});
    if(r.status===401)held={token:'',until:0};
    if(!r.ok)return json({message:r.status===429?'Spotify is busy. Try again in a minute.':'Spotify search failed ('+r.status+').'},r.status===429?429:502);
    const items=(await r.json()).albums?.items||[];
    return json({albums:{items:items.filter(Boolean).map(a=>({uri:a.uri,name:a.name,album_type:a.album_type,release_date:a.release_date,external_urls:a.external_urls,images:(a.images||[]).slice(-1),artists:(a.artists||[]).map(z=>({name:z.name}))}))}});
  }catch(e){
    if(e?.refused)return json({message:'Spotify didn’t accept Thumbcrate’s app details ('+e.refused+').'},502);
    return json({message:'Couldn’t reach Spotify. Try again in a moment.'},502);
  }
}
