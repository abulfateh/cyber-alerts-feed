'use strict';
const pushLook=(()=>{
 const cacheName='cyber-alerts-appearance-v1';
 const url=key=>new URL('./.push-view/'+key,typeof document==='undefined'?self.registration.scope:location.href).href;
 async function get(key){
  const result=await (await caches.open(cacheName)).match(url(key));
  return result&&result.json();
 }
 async function put(key,value){
  await (await caches.open(cacheName)).put(url(key),new Response(JSON.stringify(value),{headers:{'Content-Type':'application/json'}}));
 }
 const fields=['severity','headline','exploit','exposure','kev','cve','score','sector'];
 const initial=()=>({mode:'detailed',fields:fields.filter(f=>f!=='score'),actions:true});
 const use=(prefs,id)=>id&&Object.hasOwn(prefs?.profiles||{},id)?prefs.profiles[id]:prefs?.base||initial();
 function plain(s){return typeof s==='string'?s.replace(/https?:\/\/\S+/gi,'').replace(/[\u202a-\u202e\u2066-\u2069]/g,'').replace(/\s+/g,' ').trim():''}
 function cut(s,n){return [...s].length<=n?s:[...s].slice(0,n-1).join('').trimEnd()+'…'}
 function format(payload,settings,ar=false){
  const l=(en,rtl)=>ar?rtl:en;
  const info=payload.info||{},news=payload.type==='news',test=payload.tag==='cyber-alerts-test';
  if(test)return {title:l('Notifications enabled','الإشعارات مفعّلة'),body:l('This device can receive alerts.','يمكن لهذا الجهاز تلقّي التنبيهات.'),actions:[]};
  const look=settings||initial(),compact=look.mode==='compact';
  const selected=look.mode==='custom'&&Array.isArray(look.fields)?look.fields:compact?['severity','headline']:initial().fields;
  const has=k=>selected.includes(k);
  const state=info.kind==='materialUpdates'?l('Updated','تحديث'):info.kind==='newAlerts'?l('New','جديد'):'';
  const category=news?l('Cyber news','أخبار سيبرانية'):l('Alert','تنبيه');
  const level=plain(info.severity).match(/\b(critical|high|important|medium|moderate|low)\b/i)?.[1]?.toLowerCase();
  const levels={critical:['Critical','حرجة'],high:['High','عالية'],important:['Important','مهمة'],medium:['Medium','متوسطة'],moderate:['Moderate','متوسطة'],low:['Low','منخفضة']};
  const sev=!news&&has('severity')&&level?levels[level][+ar]:'';
  const cve=!news&&has('cve')&&/^CVE-\d{4}-\d{4,}$/.test(info.cve)?info.cve:'';
  const text=plain(ar&&info.ar)||plain(info.headline)||plain(payload.body);
  const subject=plain(info.subject).replace(/^(?:not (?:applicable|specified|disclosed)|unknown|n\/a)$/i,'');
  const heading=[state,news?category:sev,subject||(!news&&!sev?category:'')].filter(Boolean);
  const marker=news?'🟣 ':sev&&level==='critical'?'🔴 ':sev&&['high','important'].includes(level)?'🟠 ':'';
  const title=marker+cut(heading.join(' · ')||category,60);
  const facts=[];
  if(!news){
   if(has('exploit')){
    if(info.exploit==='confirmed_in_the_wild'||info.listed===true)facts.push(l('Exploited','استغلال مؤكد'));
    else if(info.exploit==='demonstrated_not_confirmed_in_the_wild')facts.push(l('Demonstrated only','استغلال تجريبي فقط'));
   }
   if(has('exposure')){
    if(info.exposure==='usually_internet_facing')facts.push(
     info.exposure_detail==='potentially_internet_facing'?l('Potentially internet-facing','قد يتعرّض للإنترنت'):
     info.exposure_detail==='usually_internet_facing'?l('Usually internet-facing','متاح عادةً للإنترنت'):
     l('Internet exposure risk','احتمال التعرّض للإنترنت'));
    if(info.exposure==='usually_internal')facts.push(l('Usually internal','عادةً داخلي'));
   }
   if(has('kev')&&info.listed===true){
    const due=/^\d{4}-\d{2}-\d{2}$/.test(info.due)?info.due:'';
    const date=due&&Number.isFinite(Date.parse(due))?new Intl.DateTimeFormat(ar?'ar-BH-u-nu-latn':'en-GB',{timeZone:'UTC',day:'numeric',month:'short',year:'numeric'}).format(new Date(due)):'';
    facts.push('CISA KEV'+(date?l(' due ',' · المهلة ')+date:''));
   }
   if(cve&&!(look.mode==='detailed'&&info.listed&&info.due))facts.push(ar?'\u2066'+cve+'\u2069':cve);
   if(has('score')&&Number.isFinite(info.score)&&info.score>=0&&info.score<=10)facts.push('CVSS '+info.score);
  }
  if((news||look.mode==='custom')&&has('sector')&&plain(info.sector))facts.push(plain(info.sector).replace(/_/g,' '));
  const show=has('headline')&&text&&text.toLowerCase()!==subject.toLowerCase();
  const lines=[];
  if(show&&(compact||news||!facts.length||look.mode==='custom'))lines.push(cut(text,compact?88:facts.length?72:136));
  if(facts.length){
   const split=look.mode==='detailed'?facts.findIndex(v=>v.startsWith('CISA KEV')||v.includes('CVE-')):-1;
   if(split>0)lines.push(facts.splice(0,split).join(' · '));
   lines.push(facts.join(' · '));
  }
  if(!lines.length)lines.push(l('Tap to view details','اضغط لعرض التفاصيل'));
  const actions=look.actions===false?[]:[{action:'view',title:l('View alert','عرض التنبيه')},{action:'save',title:l('Save','حفظ')}];
  return {title,body:cut(lines.join('\n'),compact?88:216),actions};
 }
 function example(sample,ar){
  const tr=(en,rtl)=>ar?rtl:en;
  const news=sample==='news';
  const due=new Date(Date.now()+3*86400000).toISOString().slice(0,10);
  return {type:news?'news':'vulnerability',info:news?
   {kind:'newAlerts',subject:'Atlas',headline:'Company confirms a data breach affecting customer records',ar:'الشركة تؤكد تسرّب بيانات من سجلات العملاء',sector:tr('Finance','القطاع المالي')}:
   {subject:'Atlas Gateway',kind:sample==='new'?'newAlerts':'materialUpdates',severity:sample==='new'?'Critical':'High',headline:sample==='new'?'Security update available for exposed gateways':'Vendor confirms active exploitation',ar:sample==='new'?'تحديث أمني متاح للبوابات المكشوفة للإنترنت':'الشركة تؤكد استغلال الثغرة فعليًا',exploit:'confirmed_in_the_wild',exposure:'usually_internet_facing',listed:true,due,cve:'CVE-0000-1234',score:9.4,sector:tr('Technology','التقنية')}};
 }
 // Stable wire order. Only these flags can travel through the test endpoint.
 const wire=['severity','headline','exploit','exposure','kev','cve','score','sector'];
 function encodeTest(type,look,ar){
  const bits=wire.reduce((n,k,i)=>look.fields.includes(k)?n|(1<<i):n,0);
  return '1'+(type==='news'?'w':type==='update'?'u':'n')+(look.mode==='compact'?'c':look.mode==='custom'?'x':'d')+(ar?'a':'e')+(look.actions===false?'0':'1')+bits.toString(16).padStart(2,'0');
 }
 function testPreview(code){
  if(typeof code!=='string'||!/^1[nuw][cdx][ae][01][0-9a-f]{2}$/.test(code))return null;
  const sample={n:'new',u:'update',w:'news'}[code[1]],ar=code[3]==='a',mask=parseInt(code.slice(5),16);
  const look={mode:{c:'compact',d:'detailed',x:'custom'}[code[2]],actions:code[4]==='1',fields:wire.filter((k,i)=>mask&(1<<i))};
  const value=format(example(sample,ar),look,ar);
  return {...value,ar,title:(ar?'اختبار · ':'Test · ')+value.title,body:value.body.replace('CVE-0000','CVE-20XX')};
 }

 return {format,use,get,put,fields,initial,cacheName,url,encodeTest,testPreview};
})();

'use strict';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e=>e.waitUntil(self.clients.claim()));
// Cloudflare sends the public event ID as the notification tag.
const eventId=value=>typeof value==='string'&&/^evt-live-[A-Za-z0-9-]{1,150}$/.test(value)?value:'';
const windows=async()=>(await self.clients.matchAll({type:'window',includeUncontrolled:true}))
 .filter(client=>client.url.startsWith(self.registration.scope));
const pairTag=value=>typeof value==='string'&&/^cyber-alerts-pair-([a-f0-9]{16})-([12])$/.exec(value);

// Each receipt gets its own key, even for simultaneous pushes with the same tag.
// Serialize pruning and changes in one transaction. Never revive a cleared entry.
async function deviceHistory(op,data){
 const result=await new Promise((resolve,reject)=>{
  const open=indexedDB.open('cyber-alerts-device-history-v1',1);
  open.onupgradeneeded=()=>open.result.createObjectStore('receipts',{keyPath:'key',autoIncrement:true});
  open.onerror=()=>reject();
  open.onsuccess=()=>{
   const db=open.result;
   try{
    const tx=db.transaction('receipts','readwrite'),store=tx.objectStore('receipts');
    let result=[];
    tx.oncomplete=()=>resolve(result);
    tx.onabort=()=>reject();
    if(op==='clear'){store.clear();return}
    if(op==='start'){
     const entry=store.add(data);
     entry.onsuccess=()=>{result=entry.result};
    }
    const list=store.getAll();
    list.onsuccess=()=>{
     const cutoff=Date.now()-7*86400000,rows=[];
     for(const row of list.result.sort((a,b)=>b.receivedAt-a.receivedAt||b.key-a.key)){
      if(row.receivedAt<cutoff||rows.length>=50){store.delete(row.key);continue}
      if(op==='finish'&&row.key===data.key)store.put({...row,...data});
      rows.push(row);
     }
     if(op==='read')result=rows;
    };
   }catch{reject()}finally{db.close()}
  };
 });
 if(op!=='read')await windows().then(tabs=>{
  for(const tab of tabs)tab.postMessage({type:'cyber-history-changed'});
 }).catch(()=>{});
 return result;
}
self.addEventListener('message',e=>{
 const port=e.ports?.[0],type=e.data?.type;
 if(!port||e.source?.type!=='window'||!e.source.url.startsWith(self.registration.scope))return;
 if(type==='cyber-sample-version')return port.postMessage('sample-v1');
 if(type==='cyber-pair-version')return port.postMessage('pair-v1');
 if(type!=='cyber-history-read'&&type!=='cyber-history-clear')return;
 e.waitUntil(deviceHistory(type==='cyber-history-clear'?'clear':'read').then(
  rows=>port.postMessage({ok:true,rows}),()=>port.postMessage({ok:false})
 ));
});
self.addEventListener('push', e=>{
 const receivedAt=Date.now();
 let raw;try{raw=e.data?.json()}catch{}
 const p=raw&&typeof raw==='object'?raw:{},tag=typeof p.tag==='string'&&p.tag?p.tag.slice(0,170):'cyber-alerts',id=eventId(tag);
 const match=pairTag(tag),pair=match?.[1]||'',part=Number(match?.[2]||0);
 let title='Cyber Alerts';
 const receipt=deviceHistory('start',{eventId:id,title,receivedAt,shownAt:0,error:'',pair,part}).catch(()=>0);
 const shown=(async()=>{
  let prefs,lang;
  try{[prefs,lang]=await Promise.all([pushLook.get('settings'),pushLook.get('language')])}catch{}
  let ar=lang==='ar';
  if(id&&(ar||lang==null)&&!p.info?.ar)try{
   const cache=await caches.open('cyber-alerts-language-v1');
   const titles=await cache.match(new URL('./push-ar.json',self.registration.scope).href);
   const local=titles&&(await titles.json())[id];
   if(typeof local==='string'&&local){ar=true;p.info={...p.info,ar:local}}
  }catch{}
  let result;
  const sample=tag==='cyber-alerts-test'&&pushLook.testPreview(p.sampleCode);
  if(sample)ar=sample.ar;
  if(pair){
   const label=ar?(part===1?'الإشعار الأول':'الإشعار الثاني'):(part===1?'First notification':'Second notification');
   result={title:ar?'اختبار '+part+' من 2':'Test '+part+' of 2',body:'Cyber Alerts · '+label,actions:[]};
  }else try{result=sample||pushLook.format(p,pushLook.use(prefs,p.profile),ar)}
  catch{result={title:ar?'تنبيه أمني':'Security alert',body:String(p.body||'').slice(0,160),actions:[]}}
  title=result.title;
  // Chrome on Android can generate a site initial when icon is absent. Keep the badge separate.
  const icon=new URL('notification-clear-v1.png',self.registration.scope).href;
  const config={body:result.body,tag,data:{eventId:id},icon,badge:new URL('ca06-badge.png',self.registration.scope).href,lang:ar?'ar':'en',dir:ar?'rtl':'ltr'};
  const count=self.Notification?.maxActions??2;
  if((id||sample)&&count&&result.actions.length)config.actions=count===1?[result.actions[1]]:result.actions;
  try{await self.registration.showNotification(result.title,config)}
  catch(err){
   if(!config.actions||err.name!=='TypeError')throw err;
   delete config.actions;await self.registration.showNotification(result.title,config);
  }
 })();
 // Display proceeds independently of storage. Success means the browser API resolved.
 async function finish(error){
  const shownAt=error?0:Date.now(),key=await receipt;
  if(key)await deviceHistory('finish',{key,title,shownAt,error}).catch(()=>{});
 }
 const tracked=shown.then(()=>finish(''),async err=>{
  const names=['AbortError','DataCloneError','InvalidStateError','NotAllowedError','NotSupportedError','SecurityError','TypeError'];
  await finish(names.includes(err?.name)?err.name:'Error');
  throw err;
 });
 e.waitUntil(Promise.all([tracked,id&&windows().then(tabs=>{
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
 const test=e.notification.tag==='cyber-alerts-test'||pairTag(e.notification.tag);
 const url=new URL('index.html',self.registration.scope);
 url.searchParams.set('release','2026.12.22.026');
 if(id)url.hash='event='+id;
 else if(test)url.hash='notifications';
 e.notification.close();
 e.waitUntil((async()=>{
  const tabs=await windows().catch(()=>[]);
  if(test){
   if(e.action==='save')return;
   const preview=tabs.find(t=>t.url.includes('#notifications'));
   if(preview)try{await preview.focus();return}catch{}
  }
  if(e.action==='save'&&id)try{
   await pushLook.put('bookmark/'+id,true);
   for(const t of tabs)t.postMessage({type:'cyber-save-event',id});
   return;
  }catch{}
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

// Revalidate the two app entry points when launching from the home screen
// or a deep link. Leave feed, asset, update-check and push traffic alone.
const startPage = new URL('./', self.registration.scope).href;
const indexPage = new URL('./index.html', self.registration.scope).href;
self.addEventListener('fetch', event => {
 const req = event.request;
 if (req.method !== 'GET' || req.mode !== 'navigate') return;
 const url = new URL(req.url);
 url.search = '';
 url.hash = '';
 if (url.href !== startPage && url.href !== indexPage) return;
 event.respondWith(fetch(req, {cache:'no-cache'}).catch(() => fetch(req)));
});

// Only public site icons are stored in this icon cache.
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
