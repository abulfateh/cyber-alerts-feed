'use strict';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push', e=>{
 let p;try{p=e.data?.json();}catch{}
 const title=String(p?.title||'Cyber Alerts').slice(0,100);
 const body=String(p?.body||'Open Cyber Alerts to check for updates.').slice(0,180);
 e.waitUntil(self.registration.showNotification(title,{body,tag:String(p?.tag||'cyber-alerts').slice(0,170),icon:'../push-test/icon-192.png'}));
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
