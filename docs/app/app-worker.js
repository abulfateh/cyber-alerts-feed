'use strict';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push', e=>{
 let p;try{p=e.data?.json();}catch{}
 const title=String(p?.title||'Cyber Alerts').slice(0,100);
 const body=String(p?.body||'Open Cyber Alerts to check for updates.').slice(0,180);
 e.waitUntil(self.registration.showNotification(title,{body,tag:String(p?.tag||'cyber-alerts').slice(0,170),icon:new URL('radar-192.png',self.registration.scope).href,badge:new URL('radar-badge.png',self.registration.scope).href}));
});
self.addEventListener('notificationclick', e=>{
 e.notification.close();
 const scope=self.registration.scope;
 e.waitUntil((async()=>{
  const tabs=await self.clients.matchAll({type:'window',includeUncontrolled:true});
  const app=tabs.find(t=>t.url.startsWith(scope));
  if(app) return app.focus();
  return self.clients.openWindow(scope);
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
