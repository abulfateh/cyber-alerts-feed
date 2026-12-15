'use strict';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e=>e.waitUntil(self.clients.claim()));
// Cloudflare sends the public event ID as the notification tag.
const eventId=value=>typeof value==='string'&&/^evt-live-[A-Za-z0-9-]{1,150}$/.test(value)?value:'';
const windows=async()=>(await self.clients.matchAll({type:'window',includeUncontrolled:true}))
 .filter(client=>client.url.startsWith(self.registration.scope));
self.addEventListener('push', e=>{
 let p;try{p=e.data?.json();}catch{}
 const title=String(p?.title||'Cyber Alerts').slice(0,100);
 const body=String(p?.body||'Open Cyber Alerts to check for updates.').slice(0,180);
 const tag=String(p?.tag||'cyber-alerts').slice(0,170),id=eventId(tag);
 const shown=(async()=>{
  let message=body;
  if(id)try{
   const cache=await caches.open('cyber-alerts-language-v1');
   const titles=await cache.match(new URL('./push-ar.json',self.registration.scope).href);
   const local=titles&&(await titles.json())[id];
   if(typeof local==='string'&&local)message=local.slice(0,180);
  }catch{}
  return self.registration.showNotification(title,{body:message,tag,data:{eventId:id},icon:new URL('ca06-192.png',self.registration.scope).href,badge:new URL('ca06-badge.png',self.registration.scope).href});})();
 e.waitUntil(Promise.all([shown,id&&windows().then(tabs=>{
  for(const t of tabs)t.postMessage({type:'cyber-feed-changed',id});
 }).catch(()=>{})]));
});
function sendRoute(client,id){
 return new Promise(resolve=>{
  const channel=new MessageChannel();
  const finish=handled=>{clearTimeout(timer);channel.port1.close();resolve(handled)};
  const timer=setTimeout(()=>finish(false),1100);
  channel.port1.onmessage=e=>finish(e.data===id);
  try{client.postMessage({type:'cyber-open-event',id},[channel.port2])}catch{finish(false)}
 });
}
self.addEventListener('notificationclick', e=>{
 const id=eventId(e.notification.data?.eventId)||eventId(e.notification.tag);
 const url=new URL('index.html',self.registration.scope);
 url.searchParams.set('release','2026.12.15.008');
 if(id)url.hash='event='+id;
 else if(e.notification.tag==='cyber-alerts-test')url.hash='notifications';
 e.notification.close();
 e.waitUntil((async()=>{
  const tabs=await windows().catch(()=>[]);
  const app=tabs.find(t=>t.focused)||tabs[0];
  if(app){
   try{
    if(id){
     const focused=app.focus().catch(()=>null);
     if(await sendRoute(app,id)&&await focused)return;
    }
    // A tab with an older app cannot acknowledge. Load the event URL there.
    const target=await app.navigate(url.href);
    if(target){await target.focus();return}
   }catch{}
  }
  return self.clients.openWindow(url.href);
 })());
});

// Cache only public site icons. No navigation, feed or notification requests.
const iconStore='cyber-alerts-icons-v1';
let writes=Promise.resolve();
self.addEventListener('fetch',event=>{
 const req=event.request;
 if(req.destination!=='image'||req.method!=='GET'||req.mode!=='no-cors'||
  !/^https:\/\/www\.google\.com\/s2\/favicons\?domain=[a-z0-9.-]{3,90}&sz=64$/.test(req.url))return;
 event.respondWith(siteIcon(req));
});
async function siteIcon(req){
 const key=new URL(req.url);
 key.searchParams.set('period',Math.floor(Date.now()/2592000000));
 let store;
 try{
  store=await caches.open(iconStore);
  const saved=await store.match(key.href);
  if(saved)return saved;
 }catch{}
 const response=await fetch(req.url,{mode:'no-cors',credentials:'omit',referrerPolicy:'no-referrer'});
 if(store&&response.type==='opaque'){
  const copy=response.clone();
  writes=writes.then(async()=>{
   const keys=await store.keys();
   if(keys.length>=20)await Promise.all(keys.slice(0,keys.length-19).map(k=>store.delete(k)));
   await store.put(key.href,copy);
  }).catch(()=>{});
  await writes;
 }
 return response;
}
