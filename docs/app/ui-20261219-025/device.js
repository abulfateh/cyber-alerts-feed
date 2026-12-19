'use strict';const device=(()=>{const key='cyber-alerts:cloudflare:device:v1',backend='https://cyber-alerts-push.ahmed-abulfateh.workers.dev/';
 const b64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));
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
 let prefs=null,services,reg,ready=false,error='',pending=false,live;
 function decodePrefs(p){
  const s=clear();
  if(!p){s.kind='vulnerability';s.filters={exploitability_status:['confirmed_in_the_wild'],typical_exposure:['usually_internet_facing']};return s}
  s.kind=p.news&&p.vulnerabilities?'all':p.news?'news':'vulnerability';
  s.event=p.newAlerts===false?'updates':p.materialUpdates===false?'fresh':'all';
  const d=p.details||{};
  for(const k of ['severity','sector','kev','ransomware'])if(d[k])s.filters[k]=[k==='sector'?d[k].replace(/^status:/,''):k==='ransomware'?'known':d[k]];
  if(d.audience)s.filters.audience=d.audience;
  if(p.vulnerabilities)for(const k of componentKeys)if(arr(p.filters?.[k]).length)s.filters[k]=[...p.filters[k]];
  for(const [k,vals] of Object.entries(s.filters))if(Array.isArray(vals))for(const v of vals)if(!Object.hasOwn(fieldMap[k][2],v))fieldMap[k][2][v]=v.replace(/^sector:/,'');
  s.includeNews=!!p.news;
  return s;
 }
 let loaded=false;
 function unavailable(){
  if(pending)return 'Saving changes…';
  if(!loaded)return 'Checking this device…';
  if(!ready)return error||'Push service unavailable.';
  if(services.profilesVersion!==1)return 'Refresh to load the latest push service.';
  if(!prefs&&!services.enrollment)return 'New enrollment is closed.';
  return '';
 }
 const apple=/iPhone|iPad|iPod/.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);
 const iosTab=()=>apple&&!navigator.standalone&&!matchMedia('(display-mode: standalone)').matches;
 const permission=()=>window.Notification?.permission;
 const repairKey=key+':reconnect';
 let binding='';
 async function fingerprint(sub){
  const v=sub.toJSON(),bytes=new TextEncoder().encode(JSON.stringify([v.endpoint,v.keys.p256dh,v.keys.auth]));
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
 }
 function remember(record){
  if(!record?.prefs)throw Error(retry);
  binding=record.binding||'';
  prefs=record.prefs;
 }
 let local=false,checking=0,notice='',repairNeeded=false,observed,loading=false;
 const blocked='Enable notifications in your browser settings.';
 const missing='Reconnect in Settings before saving changes.';
 const retry='Could not verify the subscription. Check again.';
 function pushPanel(){
  const panel=(status,action,label,note='',test=false)=>({status,action,label,note,test});
  if(!loaded)return panel('Checking this device…');
  if(iosTab())return panel('Open from your Home Screen','pushHelp','How to install');
  if(pending)return panel('Saving changes…');
  const p=permission();
  if(p==='denied')return panel('Notifications blocked','pushHelp','How to unblock','Allow notifications in your device or browser settings, then check again.');
  if(!ready)return panel(error||'Push service unavailable.','reloadDevice','Check again');
  if(unavailable())return panel(unavailable(),'reloadDevice','Check again');
  if(p==='default')return panel('Permission needed','enableDevice','Enable notifications',prefs?'Your existing profiles will be kept.':'Allow notifications, then choose which alerts to receive.');
  if(p!=='granted')return panel('Push service unavailable.','reloadDevice','Check again');
  if(!prefs)return panel('Permission allowed',null,null,'Create or enable a profile to start receiving alerts.');
  if(observed!==p)return panel('Checking this device…');
  if(local==='unknown')return panel(retry,'reloadDevice','Check again');
  if(!local||repairNeeded)return panel('Device disconnected','reconnectDevice','Reconnect','Your existing profiles will be kept.');
  if(live===false)return panel('Delivery paused by service','reloadDevice','Check again');
  return panel('Subscribed on this device',null,null,(activeProfiles().length||prefs.followed?.length)?'':'Create or enable a profile to start receiving alerts.',true);
 }
 function help(){
  const install=iosTab();
  const steps=install?['In Safari, tap Share, then Add to Home Screen.','Open Cyber Alerts from its icon, then tap Settings and Enable notifications.']:
   apple?['Open Settings on your device, then Notifications.','Choose Cyber Alerts and turn on Allow Notifications.']:
   /Android/.test(navigator.userAgent)?['In Chrome, open abulfateh.github.io and tap Site controls, then Permissions.','Set Notifications to Allow. Also check notifications for Chrome or Cyber Alerts in Android settings.']:
   ['Open site settings next to the address bar for abulfateh.github.io.','Set Notifications to Allow. Check that your system allows notifications for this browser.'];
  showModal(install?'How to install':'How to unblock','<ol>'+steps.map(s=>'<li>'+esc(s)+'</li>').join('')+'</ol>'+(install?'':primary('reloadDevice','Check again')));
 }
 async function inspect(){
  const id=++checking;
  const p=permission();
  if(!prefs||p!=='granted'){observed=p;local=false;return}
  let found;
  try{
   const sub=await reg.pushManager.getSubscription();
   found=!!sub&&(!sub.expirationTime||sub.expirationTime>Date.now());
   if(found&&binding)found=await fingerprint(sub)===binding;
  }catch{found='unknown'}
  if(id===checking){observed=p;local=found}
 }
 async function resume(){
  if(!ready||!loaded||pending||document.hidden)return;
  const before=observed,old=local;
  await inspect();
  if(pending||!ready||!loaded)return;
  if(before!==observed||old!==local){
   notice='';
   if($('modal').open&&$('modal').querySelector('[data-do="reloadDevice"]')&&permission()!=='denied')$('modal').close();
   sync();
  }
 }
 window.addEventListener('focus',resume);
 document.addEventListener('visibilitychange',resume);
 try{navigator.permissions?.query({name:'notifications'}).then(s=>s.addEventListener('change',resume)).catch(()=>{})}catch{}
 async function request(){
  const p=permission()==='default'?await Notification.requestPermission():permission();
  if(p!=='granted')throw Error(p==='denied'?blocked:'Permission not granted. Tap Enable notifications to try again.');
 }
 async function enable(){
  if(pending||!ready||!loaded)return;
  if(permission()==='denied'){help();return}
  pending=true;notice='';++checking;
  try{await request()}
  catch(e){if(permission()!=='denied')notice='Permission not granted. Tap Enable notifications to try again.'}
  finally{await inspect();pending=false;sync()}
 }
 async function reconnect(){
  if(!prefs||pending||!ready||!loaded)return;
  if(permission()!=='granted'){sync();return}
  pending=true;notice='';++checking;
  let step='browser';
  try{
   const t=token(false);
   if(!t||!binding||services.reconnectVersion!==1){notice='Refresh device settings before reconnecting.';return}
   // Keep the browser registration inside the tap. Never remove a working subscription.
   const existing=await reg.pushManager.getSubscription();
   const sub=existing&&(!existing.expirationTime||existing.expirationTime>Date.now())?existing:
    await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
   if(sub.expirationTime&&sub.expirationTime<=Date.now())throw Error();
   const expected=await fingerprint(sub);
   step='check';
   const before=await api('/api/subscription','GET',null,t);
   if(before.binding!==expected){
    if(before.binding!==binding||JSON.stringify(stable(before.prefs))!==JSON.stringify(stable(prefs))){
     notice='Settings changed. Check again before reconnecting.';return;
    }
    step='register';
    localStorage.setItem(repairKey,'1');repairNeeded=true;
    const result=await api('/api/subscription','POST',{reconnect:true,previousBinding:binding,subscription:sub.toJSON()},t);
    if(!result?.ok)throw Error();
   }
   step='verify';
   const record=before.binding===expected?before:await api('/api/subscription','GET',null,t);
   if(record.binding!==expected||!record.prefs)throw Error();
   remember(record);restore();localStorage.removeItem(repairKey);repairNeeded=false;
  }catch(e){
   notice=step==='browser'?'The browser could not register notifications. Check device permissions and try again.':
    e.status===404?'Registration expired. Check again to refresh this device.':
    e.status===409?'Device registration changed or is already in use. Check again.':
    step==='register'?'The service could not reconnect this device. Try again.':
    'Could not confirm the connection. Check again.';
  }finally{await inspect();pending=false;sync()}

 }

 function sync(){
  syncMarkButtons();
  if($('deviceState'))$('deviceState').innerHTML=card();
  syncImport();
  if($('lookTest'))noticeDesigner.testLabel();
  deliveryLog.sync();
  if($('ruleIssue')&&$('modal').open)updateEditor();
 }
 function restore(){
  options.rule=decodePrefs(prefs);
  if(prefs){
   profileSet=prefs.profileSet?clone(prefs.profileSet):{rev:0,profiles:[{id:'legacy',legacy:true,name:'Original rule',enabled:!!(prefs.news||prefs.vulnerabilities)}],groups:[]};
  }else if(!profileSet.rev){
   try{profileSet=JSON.parse(localStorage.getItem(draftKey))||profileSet}catch{}
  }
  for(const p of profileSet.profiles)registerValues(ruleOf(p));
 }
 async function load(){
  if(pending||loading)return;
  loading=true;notice='';error='';ready=false;loaded=false;live=undefined;++checking;sync();
  try{
   if(iosTab())throw Error('Open from your Home Screen');
   if(!window.isSecureContext||!('Notification' in window)||!navigator.serviceWorker||!('PushManager' in window))throw Error('Push is unavailable in this browser.');
   reg=await Promise.race([navigator.serviceWorker.ready,new Promise((_,reject)=>setTimeout(()=>reject(Error('Push setup pending. Retry in Settings.')),9500))]);
   services=await api('/api/key');
   if(services.alertDetailsVersion!==1||services.alertKindsVersion!==1)throw Error('Push service version unavailable.');
   binding='';
   if(token(false)){
    try{remember(await api('/api/subscription','GET',null,token(false)))}
    catch(e){if(e.status!==404)throw e;prefs=null}
   }else prefs=null;
   repairNeeded=!!prefs&&localStorage.getItem(repairKey)==='1';
   restore();await inspect();
   if(repairNeeded&&binding&&local===true){localStorage.removeItem(repairKey);repairNeeded=false}
   ready=true;
   api('/health').then(h=>{live=h.live;sync()}).catch(()=>{});
  }catch(e){error=e.message;ready=false;if(!prefs&&!profileSet.rev)restore()}
  loading=false;loaded=true;sync();
 }
 function stable(obj){
  if(Array.isArray(obj))return obj.map(stable);
  if(obj&&typeof obj==='object')return Object.fromEntries(Object.keys(obj).sort().map(k=>[k,stable(obj[k])]));
  return obj;
 }
 async function commit(set,followChange){
  if(!loaded||pending)throw Error(unavailable());
  if(set.profiles.length>64||set.groups.length>32)throw Error('This device supports up to 64 profiles and 32 groups.');
  if(!followChange&&!prefs&&!activeProfiles(set).length&&!set.rev){
   if(token(false)&&!ready)throw Error('Reload device settings before importing or saving.');
   localStorage.setItem(draftKey,JSON.stringify(set));profileSet=set;sync();return;
  }
  if(unavailable())throw Error(unavailable());
  const next={...(prefs||{vulnerabilities:true,news:false,appUpdates:false,newAlerts:true,materialUpdates:true,filters:{}}),profileSet:set};
  delete next.followed;
  if(new TextEncoder().encode(JSON.stringify(next)).length>44000)throw Error('These profiles are too large. Reduce the number of selections.');
  pending=true;notice='';++checking;
  try{
   if(!prefs)await request();
   if(permission()!=='granted')throw Error(permission()==='denied'?blocked:'Check notification settings before saving.');
   const existing=await reg.pushManager.getSubscription();
   if(prefs&&(!existing||repairNeeded||(binding&&await fingerprint(existing)!==binding)))throw Error(missing);
   const t=token(!prefs);
   if(!t)throw Error(retry);
   const sub=existing&&(!existing.expirationTime||existing.expirationTime>Date.now())?existing:
     await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
   if(sub.expirationTime&&sub.expirationTime<=Date.now())throw Error(retry);
   await api('/api/subscription','POST',{subscription:sub.toJSON(),prefs:next,followChange},t);
   const record=await api('/api/subscription','GET',null,t),read=record.prefs;
   if(record.binding&&record.binding!==await fingerprint(sub))throw Error(retry);
   if(!read?.profileSet||JSON.stringify(stable(read.profileSet))!==JSON.stringify(stable({...set,rev:set.rev+1})))throw Error('Save could not be verified. Reload before editing.');
   remember(record);restore();localStorage.removeItem(repairKey);repairNeeded=false;
   try{localStorage.removeItem(draftKey)}catch{}
  }finally{await inspect();pending=false;sync()}
 }
 function followState(){
  return {items:prefs?.followed||[],verified:ready&&loaded,active:ready&&loaded&&local===true&&!repairNeeded&&live!==false&&permission()==='granted',install:iosTab(),closed:ready&&!prefs&&!services.enrollment};
 }
 async function follow(change){
  if(unavailable()||services.followsVersion!==1||change.on&&live===false)throw Error(retry);
  if(!prefs){
   if(!change.on)throw Error(retry);
   await commit(clone(profileSet),change);
  }else{
   if(!binding||!token(false))throw Error(retry);
   const t=token(false);
   pending=true;notice='';++checking;
   try{
    if(change.on){
     await request();await inspect();
     if(!local||local==='unknown'||repairNeeded)throw Error(missing);
    }
    const result=await api('/api/subscription','POST',{binding,followChange:change},t);
    if(!result.ok)throw Error(retry);
    const record=await api('/api/subscription','GET',null,t);
    if(record.binding!==binding)throw Error(retry);
    remember(record);restore();
   }finally{await inspect();pending=false;sync()}
  }
  const present=new Set((prefs?.followed||[]).filter(f=>f.kind===change.kind).map(f=>f.id));
  if(change.ids.some(id=>present.has(id)!==change.on))throw Error(retry);
 }
 async function testPreview(sampleCode,pair=false){
  if(pair&&services?.pairVersion!==1)throw Object.assign(Error(),{status:409});
  if(!pushPanel().test||!token(false))throw Object.assign(Error(),{status:401});
  pending=true;
  try{
   await inspect();
   if(permission()!=='granted'||local!==true||repairNeeded||live===false)throw Object.assign(Error(),{status:401});
   // Avoid spending the test quota on a cached worker that can only show the old receipt.
   async function supportsSamples(){
    if(!reg.active)return false;
    return new Promise(resolve=>{
     const channel=new MessageChannel();
     const done=ok=>{clearTimeout(timer);channel.port1.close();resolve(ok)};
     const timer=setTimeout(()=>done(false),1500);
     channel.port1.onmessage=e=>done(e.data===(pair?'pair-v1':'sample-v1'));
     try{reg.active.postMessage({type:pair?'cyber-pair-version':'cyber-sample-version'},[channel.port2])}catch{done(false)}
    });
   }
   if(!await supportsSamples()){
    try{await reg.update()}catch{}
    if(!await supportsSamples())throw Object.assign(Error(),{status:409});
   }
   const response=await api('/api/test','POST',pair?{pair:true}:{sampleCode},token(false));
   if(pair){
    if(!/^[a-f0-9]{16}$/.test(response?.pair)||!Array.isArray(response.results)||response.results.length!==2||
      !response.results.every(s=>['accepted','rejected','unknown'].includes(s)))throw Error();
    return response;
   }
   if(!response?.accepted||response.sampleCode!==sampleCode)throw Error();
  }finally{pending=false;sync()}
 }

 async function manage(action){
  if(action==='testDevice'){await noticeDesigner.sendTest();return}
  if(pending||loading)return;
  if(action==='pushHelp'){help();return}
  if(action==='enableDevice'){await enable();return}
  if(action==='reconnectDevice'){await reconnect();return}
  try{
   if(action==='reloadDevice'){await load();return}
   if(!prefs||!token(false))return;
   pending=true;
   if(action==='offDevice'){
    const draft=clone(profileSet);draft.rev=0;draft.profiles=draft.profiles.map(p=>({id:p.id,name:p.name,enabled:false,rule:compactRule(ruleOf(p))}));
    localStorage.setItem(draftKey,JSON.stringify(draft));
    await api('/api/subscription','DELETE',null,token(false));prefs=null;profileSet=draft;
    const sub=await reg.pushManager.getSubscription();await sub?.unsubscribe();localStorage.removeItem(key);localStorage.removeItem(repairKey);repairNeeded=false;binding='';local=false;options.rule=decodePrefs(null);toast('Profiles saved locally. Notifications off.');
   }
  }catch(e){toast(e.message)}
  finally{pending=false;sync()}
 }
 function card(){return profileManager(pushPanel(),!!prefs,ready,loaded,notice)}
 return {load,card,commit,follow,followState,manage,testPreview,testPair:()=>testPreview(undefined,true),canTest:()=>pushPanel().test,decodePrefs,sync,unavailable,subscribed:()=>!!prefs,isLoaded:()=>loaded};
})();
