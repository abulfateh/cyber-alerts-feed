'use strict';
(() => {
 const q=id=>document.getElementById(id), form=q('pushSettings');
 if(!form) return;
 const note=q('pushStatus'), key='cyber-alerts:cloudflare:device:v1';
 const backend=form.dataset.backend;
 const u=new URL(backend);
 if(u.protocol!=='https:'||!u.hostname.endsWith('.workers.dev')||u.pathname!=='/'||u.username||u.password||u.port||u.search||u.hash)return;
 const b64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));
 const display=x=>note.textContent=x;
 function token(create){
   let t=localStorage.getItem(key);
   if(!t&&create){t=b64(crypto.getRandomValues(new Uint8Array(32)));localStorage.setItem(key,t);}
   return t;
 }
 async function api(path,method='GET',data,t){
  const res=await fetch(new URL(path,backend),{method,credentials:'omit',cache:'no-store',redirect:'error',
   signal:AbortSignal.timeout(10000),headers:{...(t?{Authorization:'Bearer '+t}:{}),...(data?{'Content-Type':'application/json'}:{})},
   body:data?JSON.stringify(data):undefined});
  const j=await res.json();
  if(!res.ok)throw Object.assign(Error(j.error||'Could not contact push service.'),{status:res.status});
  return j;
 }
 let reg, services, busy=false, prefs, live=false, loaded=false;
 const mode=q('pushVulnMode'), savedOption=q('pushSavedOption');
 const recommended=()=>({exploitability_status:['confirmed_in_the_wild'],typical_exposure:['usually_internet_facing']});
 fetch(new URL('/health',backend),{credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(7000)}).then(r=>r.ok?r.json():null).then(v=>{live=v?.live===true; if(q('notificationMode'))q('notificationMode').textContent=live?'Phone notifications are available for devices that opt in.':'Automatic phone notifications are off.';}).catch(()=>{if(q('notificationMode'))q('notificationMode').textContent='Phone notification status is temporarily unavailable.';});
 const summarize=()=>{
   const f=mode.value==='saved'?(prefs?.filters??{}):mode.value==='recommended'?recommended():
     mode.value==='custom'?(window.getCyberAlertFilters?.()??{}):{};
   const chosen=Object.entries(f).filter(([,v])=>Array.isArray(v)&&v.length);
   const pretty=chosen.map(([k,v])=>k.replaceAll('_',' ')+': '+v.map(x=>x.replaceAll('_',' ')).join(', ')).join(' · ');
   q('pushFilterSummary').textContent=!q('pushVuln').checked?'Vulnerability alerts are off.':mode.value==='recommended'?
     'Recommended: confirmed real-world exploitation of a usually internet-facing component.':
     chosen.length?pretty:mode.value==='custom'?'Select at least one value under Vulnerability filters above.':'All new vulnerability alerts will match.';
   return {f,valid:mode.value!=='custom'||chosen.length>0||!q('pushVuln').checked};
 };
 const sync=()=>{const settings=summarize();q('pushEnable').disabled=busy||!reg||!services||!loaded||!settings.valid;q('pushTest').disabled=busy||!prefs||!services;q('pushOff').disabled=busy||!prefs||!services;};
 async function work(fn){
  if(busy)return;busy=true;sync();try{await fn();}catch(e){display(e.message);}finally{busy=false;sync();}
 }
 form.addEventListener('toggle',()=>{
  if(!form.open)return;
  loaded=false;
  work(async()=>{
   if(!isSecureContext||!('Notification'in window)||!('serviceWorker'in navigator)||!('PushManager'in window))throw Error('Web Push is not supported here. On iPhone, first install the app to the Home Screen.');
   reg=await navigator.serviceWorker.getRegistration(new URL('./', location.href));
   if(!reg||!reg.active)throw Error('The notification worker is starting. Reopen settings in a moment.');
   services=await api('/api/key');
   if(token(false)){
    try{prefs=(await api('/api/subscription','GET',null,token(false))).prefs;}catch(e){if(e.status!==404)throw e;prefs=null;}
   } else prefs=null;
   savedOption.disabled=!prefs;savedOption.hidden=!prefs;mode.value=prefs?'saved':'recommended';
   loaded=true;
   if(prefs){
    q('pushVuln').checked=prefs.vulnerabilities;q('pushNews').checked=prefs.news;
    const parts=Object.entries(prefs.filters).filter(([,v])=>v.length).map(([k,v])=>k.replaceAll('_',' ')+': '+v.join(', '));
    display('Saved on this device: '+(prefs.vulnerabilities?(parts.join(' · ')||'all vulnerability alerts'):'vulnerability alerts off')+(prefs.news?' · news on':' · news off'));
   } else display(services.enrollment?'Recommended is selected. Review the rule and save to enroll.':'New enrollment is currently closed.');
  });
 });
 document.addEventListener('change',()=>{if(form.open)sync();});
 q('pushEnable').addEventListener('click',()=>{
  // Request permission before the first await, while gesture activation is still present.
  work(async()=>{
   const {f:filters,valid}=summarize();
   if(!loaded||!valid)throw Error('Review your vulnerability notification rule before saving.');
   if(!q('pushVuln').checked&&!q('pushNews').checked)throw Error('Choose a notification category.');
   if(!prefs&&!services.enrollment)throw Error('New enrollment is currently closed.');
   if(await Notification.requestPermission()!=='granted')throw Error('Notification permission was not granted.');
   let sub=await reg.pushManager.getSubscription();
   if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
   const next={vulnerabilities:q('pushVuln').checked,news:q('pushNews').checked,appUpdates:false,filters};
   await api('/api/subscription','POST',{subscription:sub.toJSON(),prefs:next},token(true));prefs=next;savedOption.disabled=false;savedOption.hidden=false;mode.value='saved';display(live?'Saved. This device will receive new alerts that match these settings.':'Saved. This device will receive matching notifications when live sending is enabled.');
  });
 });
 q('pushTest').addEventListener('click',()=>work(async()=>{await api('/api/test','POST',null,token(false));display('Push provider accepted the test. Look for a phone notification.');}));
 q('pushOff').addEventListener('click',()=>work(async()=>{await api('/api/subscription','DELETE',null,token(false));prefs=null;savedOption.disabled=true;savedOption.hidden=true;mode.value='recommended';const sub=await reg.pushManager.getSubscription();await sub?.unsubscribe();localStorage.removeItem(key);display('Notifications turned off on this device.');}));
})();
