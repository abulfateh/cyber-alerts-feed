'use strict';
self.addEventListener('push',event=>{
  try{
    if(event.data?.json()?.kind!=='pilot_v1')return;
    event.waitUntil(self.registration.showNotification('Cyber Alerts test',{
      body:'Web push is working on this device.',icon:'./shield.svg',tag:'cyber-alerts-pilot',data:{path:'./push.html'}
    }));
  }catch{}
});
self.addEventListener('notificationclick',event=>{
  event.notification.close();
  const target=new URL('./push.html',self.registration.scope).href;
  event.waitUntil((async()=>{
    for(const client of await self.clients.matchAll({type:'window',includeUncontrolled:true})){
      if(client.url===target)return client.focus();
    }
    return self.clients.openWindow(target);
  })());
});
