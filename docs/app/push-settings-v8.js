'use strict';
(() => {
 const q=id=>document.getElementById(id),form=q('pushSettings');
 if(!form)return;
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

 const choices={
  vendor:['Vendor',{}],
  exploitability_status:['Exploitation evidence',{confirmed_in_the_wild:'Confirmed exploitation',demonstrated_not_confirmed_in_the_wild:'Demonstrated, not confirmed in the wild'}],
  typical_exposure:['Typical exposure',{usually_internet_facing:'Usually internet-facing',usually_internal:'Usually internal'}],
  configuration_required:['Configuration',{default:'Default configuration affected',non_default_required:'Non-default configuration required'}],
  social_trend:['Social trend',{trending:'Trending',normal:'Normal discussion',low:'Low discussion'}],
  public_exploit_status:['Public PoC availability',{public_poc:'Public PoC reported',not_observed:'Not observed'}]
 };
 const keys=Object.keys(choices),unknown='unknown',MAX=100;
 const recommended={exploitability_status:['confirmed_in_the_wild'],typical_exposure:['usually_internet_facing']};
 const list=x=>Array.isArray(x)?x:[];
 const trim=x=>typeof x==='string'?x.trim():'';
 const vendorKey=x=>trim(x).toLowerCase();
 const allowedVendor=x=>typeof x==='string'&&!!trim(x)&&x.length<=100&&!/[\u0000-\u001f\u007f]/.test(x);
 const vendors=new Map([[unknown,'Unknown']]);
 const fmt=(k,v)=>v===unknown?'Unknown':k==='vendor'?(vendors.get(v)||v):choices[k][1][v]||v;
 const by=(a,b)=>a.localeCompare(b,undefined,{sensitivity:'base'});
 function canonical(raw){
  return Object.fromEntries(keys.map(k=>[k,[...new Set(list(raw?.[k]).filter(v=>k==='vendor'?allowedVendor(v):v===unknown||Object.hasOwn(choices[k][1],v)).map(v=>k==='vendor'?vendorKey(v):v))].sort().slice(0,MAX)]).filter(([,v])=>v.length));
 }
 const equalFilters=(a,b)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));
 const fields={audience:'pushAudience',sector:'pushSector',severity:'pushSeverity',kev:'pushKev',ransomware:'pushRansom'};
 const detailTitles={audience:'Target audience',sector:'Target sector',severity:'Severity',kev:'CISA KEV',ransomware:'Ransomware use'};
 const detailsOf=raw=>Object.fromEntries(Object.keys(fields).filter(k=>trim(raw?.[k])).map(k=>[k,trim(raw[k])]));
 function readDetails(){
  const d=detailsOf(Object.fromEntries(Object.entries(fields).map(([k,id])=>[k,q(id).value])));
  if(!q('pushVuln').checked){delete d.kev;delete d.ransomware;}
  return d;
 }
 function setDetails(d){
  for(const [k,id] of Object.entries(fields)){
   const input=q(id),v=trim(d?.[k]);
   if(k==='sector'&&v&&![...input.options].some(o=>o.value===v))input.add(new Option(v.replace(/^sector:/,''),v));
   input.value=v;
  }
 }
 function copySectorOptions(){
  const box=q('pushSector'),prev=box.value;
  box.replaceChildren(...[...q('archiveSector').options].map(o=>o.cloneNode(true)));
  if(prev&&![...box.options].some(o=>o.value===prev))box.add(new Option(prev.replace(/^sector:/,''),prev));
  box.value=prev;
 }
 function describeDetails(raw){
  return Object.entries(detailsOf(raw)).map(([k,v])=>detailTitles[k]+': '+([...q(fields[k]).options||[]].find(o=>o.value===v)?.textContent||v)).join(' · ');
 }
 function detailMatch(event,d){
  if(!d)return true;
  if(d.audience&&!d.audience.toLowerCase().split(/\s+/).every(w=>event.audience.includes(w)))return false;
  if(d.severity&&!event.bands.includes(d.severity))return false;
  if(d.sector&&!targetingMatches(event.target,d.sector))return false;
  return event.type!=='vulnerability'||((!d.kev||event.kev===d.kev)&&(!d.ransomware||event.ransomware===d.ransomware));
 }
 function detailChanged(){editTouched=true;display('');sync();}
 for(const id of Object.values(fields))q(id).addEventListener(id==='pushAudience'?'input':'change',detailChanged);
 q('clearDetails').onclick=()=>{setDetails({});detailChanged();};

 function liveEvents(data,now){
  const events=new Map();
  for(const row of list(data)){
   if(!row||!['news','vulnerability'].includes(row.type)||!/^[A-Za-z0-9-]{1,120}$/.test(row.id??''))continue;
   for(const [index,e] of list(row.events).entries()){
    const t=Date.parse(e?.reported_at);
    if(!e||!/^evt-live-[A-Za-z0-9-]{1,150}$/.test(e.id??'')||events.has(e.id)||!trim(e.title)||!Number.isFinite(t)||t>now||t<now-7*86400000)continue;
    const a=e.assessment, parts=list(a?.affected_components).filter(x=>x&&typeof x==='object');
    const revision={...row,events:row.events.slice(0,index+1)},meta=archiveFields(revision);
    events.set(e.id,{kind:eventIsNew(row,e,index)?'newAlerts':'materialUpdates',audience:meta.audience.toLowerCase(),bands:archiveSeverityBands(meta.severity),target:reportTargeting(revision),kev:kevStatus(row).status,ransomware:ransomMatches(revision,t).length?'confirmed':'',type:row.type,t,title:trim(e.title),scope:(parts.length?parts:a?[a]:[]).slice(0,30)});
   }
  }
  return [...events.values()].sort((a,b)=>b.t-a.t);
 }
 function scopeValues(a,k){
  if(k==='vendor'){
   const v=[typeof a.vendor==='string'?a.vendor.slice(0,100):'',...list(a.vendor_candidates).filter(x=>typeof x==='string').slice(0,12).map(x=>x.slice(0,100))].map(vendorKey).filter(x=>x&&x!==unknown);
   return v.length?v:[unknown];
  }
  const v=k==='public_exploit_status'&&a[k]==='public_usable_confirmed'?'public_poc':a[k];
  return [Object.hasOwn(choices[k][1],v)?v:unknown];
 }
 function match(event,pref){
  if(!pref[event.kind]||!detailMatch(event,pref.details))return null;
  if(event.type==='news')return pref.news?'News · matches selected details':null;
  if(!pref.vulnerabilities)return null;
  const filters=Object.entries(pref.filters);
  if(!filters.length)return pref.details?.ransomware?'Confirmed ransomware use':'All vulnerabilities are on';
  const component=event.scope.find(a=>filters.every(([key,sel])=>scopeValues(a,key).some(v=>sel.includes(v))));
  if(!component)return null;
  return filters.map(([k,sel])=>scopeValues(component,k).filter(v=>sel.includes(v)).map(v=>fmt(k,v)).join(' or ')).join(' · ');
 }
 const node=(tag,txt,cl)=>{const e=document.createElement(tag);if(txt)e.textContent=txt;if(cl)e.className=cl;return e;};
 const initial={newAlerts:true,materialUpdates:true,vulnerabilities:true,news:false,appUpdates:false,filters:recommended};
 const inputMode=()=>form.querySelector('input[name=pushVulnMode]:checked')?.value||'recommended';
 const loadedMode=fs=>equalFilters(fs,recommended)?'recommended':Object.keys(fs).length?'custom':'all';
 const selectMode=value=>{form.querySelectorAll('input[name=pushVulnMode]').forEach(x=>{x.checked=x.value===value;});};
 const statusDevice=s=>{q('pushDeviceStatus').textContent=s;};
 let reg,services,prefs=null,busy=false,loaded=false,live=null,draft={},editTouched=false,previewEvents=[],feedReady=false,feedStale=false,registry=[],loadError=false;
 let lastVendorSignature='';
 function ruleText(fs){return Object.entries(fs).map(([k,vs])=>choices[k][0]+': '+vs.map(v=>fmt(k,v)).join(' or ')).join(' · ');}
 function explain(rule){
  const parts=[];
  if(rule.vulnerabilities)parts.push(Object.keys(rule.filters).length?'Vulnerabilities: '+(equalFilters(rule.filters,recommended)?'confirmed exploitation and usually internet-facing':ruleText(rule.filters)):'All vulnerabilities');
  if(rule.news)parts.push('Cybersecurity news');if(parts.length&&describeDetails(rule.details))parts.push(describeDetails(rule.details));
  if(!rule.newAlerts&&!rule.materialUpdates)return 'Select New Alerts, Material Updates or both.';
  if(parts.length)parts.unshift([rule.newAlerts?'New Alerts':'',rule.materialUpdates?'Material Updates':''].filter(Boolean).join(' + '));
  return parts.length?parts.join(' | '):'No alert types selected';
 }
 function current(){
  const mode=inputMode();
  const filters=canonical(mode==='recommended'?recommended:mode==='custom'?draft:{});
  return {newAlerts:q('newAlerts').checked,materialUpdates:q('materialUpdates').checked,vulnerabilities:q('pushVuln').checked,news:q('pushNews').checked,appUpdates:prefs?.appUpdates===true,details:readDetails(),filters};
 }
 function same(a,b){return a.newAlerts===b.newAlerts&&a.materialUpdates===b.materialUpdates&&JSON.stringify(detailsOf(a.details))===JSON.stringify(detailsOf(b.details))&&a.vulnerabilities===b.vulnerabilities&&a.news===b.news&&a.appUpdates===b.appUpdates&&equalFilters(a.filters,b.filters);}
 function syncOptions(){
  for(const group of registry){
   const selected=list(draft[group.key]);
   group.count.textContent=selected.length?selected.length+' selected':'Any';
   group.box.querySelectorAll('input[type=checkbox]').forEach(x=>{x.checked=selected.includes(x.value);x.disabled=!x.checked&&selected.length>=MAX;});
  }
 }
 function buildOptions(){
  if(!registry.length){
   const fields=q('pushCustomFields');
   for(const [key,[name]] of Object.entries(choices)){
    const details=node('details',null,'push-filter-group'),summary=node('summary',name),count=node('small','Any'),box=node('div',null,'push-filter-values');
    summary.append(count);details.append(summary);
    let search=null;
    if(key==='vendor'){
     search=node('input');search.type='search';search.placeholder='Find a vendor';search.setAttribute('aria-label','Find a vendor');details.append(search);
     search.oninput=()=>applySearch(box,search.value);
    }
    details.append(box);fields.append(details);registry.push({key,count,box,search});
   }
  }
  const allVendors=[...new Set([...vendors.keys(),...list(draft.vendor),...list(prefs?.filters?.vendor)])].sort((a,b)=>by(fmt('vendor',a),fmt('vendor',b)));
  const signature=JSON.stringify(allVendors.map(v=>[v,fmt('vendor',v)]));
  for(const {key,box,search} of registry){
   if(key==='vendor'&&signature===lastVendorSignature||key!=='vendor'&&box.children.length)continue;
   const values=key==='vendor'?allVendors:[...Object.keys(choices[key][1]),unknown];
   box.replaceChildren(...values.map(v=>{
    const label=node('label',null,'push-check'),check=node('input');check.type='checkbox';check.value=v;
    label.append(check,node('span',fmt(key,v)));
    check.onchange=()=>{
     const set=new Set(list(draft[key]));
     check.checked?set.add(v):set.delete(v);
     draft=canonical({...draft,[key]:[...set]});editTouched=true;sync();
    };
    return label;
   }));
   if(search)applySearch(box,search.value);
  }
  lastVendorSignature=signature;syncOptions();
 }
 function applySearch(box,search){
  const query=vendorKey(search);
  for(const label of box.children)label.hidden=!!query&&!vendorKey(label.textContent).includes(query);
 }
 function updateFeed(){
  copySectorOptions();const snapshot=window.cyberPushFeed?.()||{};
  feedReady=snapshot.ready===true;feedStale=snapshot.stale===true;
  const rows=list(snapshot.records);
  previewEvents=liveEvents(rows,Date.now());
  const add=(a)=>{
   for(const v of [a?.vendor,...list(a?.vendor_candidates)]){
    if(allowedVendor(v)&&vendorKey(v)!==unknown&&!vendors.has(vendorKey(v)))vendors.set(vendorKey(v),trim(v));
   }
  };
  for(const r of rows)if(r.type==='vulnerability'){
   add(r);list(r.affected_components).forEach(add);
   for(const e of list(r.events)){add(e.assessment);list(e.assessment?.affected_components).forEach(add);}
  }
  if(inputMode()==='custom'&&q('pushVuln').checked)buildOptions();
  sync();
 }
 function preview(p,valid){
  const count=q('pushPreviewCount'),out=q('pushPreviewList');
  out.replaceChildren();
  if(!p.newAlerts&&!p.materialUpdates){count.textContent='Choose New Alerts, Material Updates or both.';return;}
  if(!valid){count.textContent='Choose an alert type and add at least one custom filter if needed.';return;}
  if(!feedReady){count.textContent=feedStale?'Feed unavailable. Refresh the app to see matches.':'Waiting for the feed…';return;}
  const hits=[];
  for(const ev of previewEvents){const reason=match(ev,p);if(reason)hits.push({ev,reason});}
  const fresh=hits.filter(h=>h.ev.kind==='newAlerts').length;
  count.textContent=hits.length+' of '+previewEvents.length+' match · '+fresh+' new · '+(hits.length-fresh)+' updates'+(feedStale?' · Last loaded feed':'');
  const date=new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'short',timeZone:'Asia/Bahrain'});
  out.replaceChildren(...hits.slice(0,3).map(({ev,reason})=>{
   const li=node('li');li.append(node('strong',ev.title),node('small',date.format(ev.t)+' · '+(ev.kind==='newAlerts'?'New alert':'Material update')+' · '+reason));return li;
  }));
  if(hits.length>3)out.append(node('li','Showing the latest 3 matches.','muted'));
 }
 function sync(){
  const p=current(), custom=inputMode()==='custom', dirty=prefs?!same(p,prefs):editTouched;
  const kinds=p.newAlerts||p.materialUpdates;
  const help=q('kindHelp');help.classList.toggle('invalid',!kinds);
  help.textContent=kinds?'Choose one or both. Adding a source or editing the text alone will not trigger an alert.':'Select at least one option. Use Turn off to stop all notifications.';
  const valid=kinds&&(p.vulnerabilities||p.news)&&(!p.vulnerabilities||!custom||Object.keys(p.filters).length>0);
  q('kevRuleLabel').hidden=q('ransomRuleLabel').hidden=!p.vulnerabilities;q('pushVulnEditor').hidden=!p.vulnerabilities;q('pushCustom').hidden=!custom;
  q('pushFilterSummary').textContent=p.vulnerabilities&&custom&&!Object.keys(p.filters).length?'Pick at least one filter or choose All vulnerabilities.':'Selected: '+explain(p);
  q('pushEnable').textContent=prefs?'Save changes':'Enable notifications';
  const unsupported=p.details.ransomware&&services?.ransomwareVersion!==1;
  if(unsupported)q('pushFilterSummary').textContent+=' · Preview only until the push service is updated.';
  q('pushEnable').disabled=!!unsupported||busy||!reg||!services||!loaded||!valid||(prefs&&!dirty)||(!prefs&&!services.enrollment);
  q('pushReset').hidden=!dirty;q('pushReset').disabled=busy;
  q('pushTest').disabled=busy||!prefs||!services;q('pushOff').disabled=busy||!prefs||!services;
  q('pushSaved').textContent=!loaded?(loadError?'Could not verify settings on this device.':'Checking settings on this device…'):prefs?'Active on this device: '+explain(prefs)+(live===false?' · Automatic sending is paused.':''):'Notifications are off on this device.';
  if(p.vulnerabilities&&custom)buildOptions();
  preview(p,valid);
 }
 function restore(){
  const p=prefs||initial;setDetails(p.details);
  q('newAlerts').checked=p.newAlerts;q('materialUpdates').checked=p.materialUpdates;
  q('pushVuln').checked=p.vulnerabilities;q('pushNews').checked=p.news;
  draft=canonical(p.filters);selectMode(loadedMode(draft));if(inputMode()!=='custom')draft={};
  editTouched=false;
 }
 async function work(fn,onError=display){
  if(busy)return;busy=true;sync();try{await fn();}catch(e){onError(e.message);}finally{busy=false;sync();}
 }
 const rescan=()=>work(async()=>{
  if(loaded)return;
  loadError=false;
  if(!isSecureContext||!('Notification'in window)||!('serviceWorker'in navigator)||!('PushManager'in window))throw Error('Web Push is unavailable here. On iPhone, open the app from your Home Screen after installing it.');
  reg=await navigator.serviceWorker.getRegistration(new URL('./',location.href));
  if(!reg||!reg.active)throw Error('Notification setup is still starting. Reopen Notifications to retry.');
  services=await api('/api/key');if(services.alertDetailsVersion!==1||services.alertKindsVersion!==1)throw Error('New push filters unavailable. Refresh before saving.');
  if(token(false)){
   try{const saved=(await api('/api/subscription','GET',null,token(false))).prefs;prefs={...saved,newAlerts:saved.newAlerts!==false,materialUpdates:saved.materialUpdates!==false,filters:canonical(saved.filters)};}catch(e){if(e.status!==404)throw e;prefs=null;}
  }
  const localChanges=editTouched;loaded=true;
  if(!localChanges)restore();
  display(!prefs&&!services.enrollment?'New enrollment is currently closed.':'');
 },msg=>{loadError=true;display(msg);});
 fetch(new URL('/health',backend),{credentials:'omit',cache:'no-store',signal:AbortSignal.timeout(7000)}).then(r=>r.ok?r.json():null).then(v=>{
  live=v? v.live===true:null;if(q('notificationMode'))q('notificationMode').textContent=live===null?'Phone notification status is temporarily unavailable.':live?'Phone notifications are available for devices that opt in.':'Automatic phone notifications are off.';sync();
 }).catch(()=>{if(q('notificationMode'))q('notificationMode').textContent='Phone notification status is temporarily unavailable.';});
 window.addEventListener('cyber-push-open',rescan);
 window.addEventListener('cyber-push-feed',updateFeed);
 form.addEventListener('change',ev=>{
  if(ev.target.matches('input[name=pushVulnMode],#pushVuln,#pushNews,#newAlerts,#materialUpdates')){editTouched=true;display('');sync();}
 });
 q('pushImport').onclick=()=>{
  const archive=window.getCyberAlertFilters?.();
  for(const v of list(archive?.vendor))if(allowedVendor(v)&&!vendors.has(vendorKey(v)))vendors.set(vendorKey(v),trim(v));
  const next=canonical(archive);
  const d=detailsOf(Object.fromEntries(Object.keys(fields).map(k=>[k,archive[k]?.[0]])));
  if(trim(d.audience).length>240){display('Shorten the audience filter to 240 characters.');return;}if(!Object.keys(next).length&&!Object.keys(d).length){display('Choose at least one condition.');return;}
  if(window.archiveNotificationType?.()==='news'){q('pushNews').checked=true;q('pushVuln').checked=false;}else if(Object.keys(next).length||d.kev||d.ransomware||window.archiveNotificationType?.()==='vulnerability')q('pushVuln').checked=true;
  setDetails(d);selectMode(Object.keys(next).length?'custom':'all');q('pickArchive').open=false;
  draft=next;editTouched=true;display('Archive selections copied. Save to apply them to notifications.');sync();
 };
 q('pushReset').onclick=()=>{restore();display('');sync();};
 q('pushEnable').onclick=()=>work(async()=>{
  const next=current();
  if(next.details.ransomware&&services?.ransomwareVersion!==1)throw Error('Refresh to check ransomware filter availability.');
  if(!loaded||(!next.newAlerts&&!next.materialUpdates)||(!next.vulnerabilities&&!next.news)||(next.vulnerabilities&&inputMode()==='custom'&&!Object.keys(next.filters).length))throw Error('Choose an alert type and check the vulnerability rule.');
  if(!prefs&&!services.enrollment)throw Error('New enrollment is currently closed.');
  if(Notification.permission!=='granted'&&await Notification.requestPermission()!=='granted')throw Error('Allow notifications in your browser or device settings, then try again.');
  let sub=await reg.pushManager.getSubscription();
  if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:decode(services.publicKey)});
  await api('/api/subscription','POST',{subscription:sub.toJSON(),prefs:next},token(true));
  const saved=(await api('/api/subscription','GET',null,token(false))).prefs;
  if(!saved||!same({...saved,newAlerts:saved.newAlerts!==false,materialUpdates:saved.materialUpdates!==false},next))throw Error('Could not verify the saved rule. Reopen notifications to check.');
  prefs=saved;editTouched=false;display('Saved on this device.');
 });
 q('pushTest').onclick=()=>work(async()=>{await api('/api/test','POST',null,token(false));statusDevice('Test accepted by the push provider. Check this device for the notification.');},statusDevice);
 q('pushOff').onclick=()=>work(async()=>{
  await api('/api/subscription','DELETE',null,token(false));prefs=null;
  const sub=await reg.pushManager.getSubscription();try{await sub?.unsubscribe();}finally{localStorage.removeItem(key);restore();display('');statusDevice('Notifications turned off on this device.');}
 },statusDevice);
 updateFeed();
 if(location.hash==='#notifications')q('jumpPush').click();
})();