'use strict';
const draftKey='cyber-alerts:profile-drafts:v1';
let profileSet={rev:0,profiles:[],groups:[]},profileDraft,transferData,transferUrl='',profileBusy=false;
const newId=()=>crypto.randomUUID();
const ruleOf=p=>p.legacy?options.rule:p.rule;
function compactRule(s){return {kind:s.kind,event:s.event,query:s.query.trim(),includeNews:!!s.includeNews,filters:clone(s.filters)}}
function registerValues(s){
 for(const k of ['vendor','sector','days'])for(const v of arr(s.filters[k])){
  const dic=fieldMap[k][2];
  if(!Object.hasOwn(dic,v))Object.defineProperty(dic,v,{value:k==='days'&&v!=='unknown'?v+' days':v.replace(/^sector:/,''),enumerable:true,writable:true,configurable:true});
 }
}
function activeProfiles(set=profileSet){
 return set.profiles.filter(p=>{
  const gs=set.groups.filter(g=>g.members.includes(p.id));
  return p.enabled&&(!gs.length||gs.some(g=>g.enabled));
 });
}
function uniqueName(name,list){
 let n=name,i=1;
 while(list.some(x=>x.name.toLowerCase()===n.toLowerCase()))n=name.slice(0,49)+' ('+(++i)+')';
 return n;
}
const outline=(a,t)=>button(a,t,false,'outline'),primary=(a,t)=>button(a,t,false,'primary');
function profileManager(panel,subscribed,ready,loaded,notice){
 const {status,action,label,note,test}=panel;
 const {profiles,groups}=profileSet,active=activeProfiles();
 function row(x,i,isGroup){
  const code=(isGroup?'G':'P')+':'+i;
  const members=isGroup?profiles.filter(p=>x.members.includes(p.id)):[];
  const labels=groups.filter(g=>g.members.includes(x.id)).map(g=>g.name);
  const info=isGroup?members.map(p=>p.name).join(' · '):describe(ruleOf(x));
  const status=!x.enabled?'Paused':isGroup?members.filter(p=>p.enabled).length+' of '+members.length+' on':active.includes(x)?'On':'Group paused';
  return '<div class="prRow"><button class="prInfo" data-do="edit'+code+'"><strong>'+esc(x.name)+'</strong><small>'+esc(info)+'</small><span class="prState">'+status+(labels.length?' · '+esc(labels.join(' · ')):'')+'</span></button>'+
   control('share'+code,'share-2','Share '+(isGroup?'group':'profile'))+
   '<button role="switch" class="switch" aria-checked="'+x.enabled+'" data-on="'+x.enabled+'" data-do="toggle'+code+'" aria-label="'+esc(x.name)+'"></button>'+control('menu'+code,'chevron-down','More actions')+'</div>';
 }
 return '<div class="prTop"><div role="status"><b>'+esc(status)+'</b><small>'+active.length+' active · '+profiles.length+(profiles.length===1?' profile':' profiles')+'</small></div>'+control('reloadDevice','refresh-cw','Reload device settings')+'</div>'+
 (note?'<p class="small">'+esc(note)+'</p>':'')+
 (notice?'<p class="small amber" role="alert">'+esc(notice)+'</p>':'')+
 '<div class="prActions">'+(action?primary(action,label):'')+((action==='pushHelp'&&label==='How to unblock'||action==='reconnectDevice'&&notice)?outline('reloadDevice','Check again'):'')+
 (loaded?(action?outline:primary)('newP','New profile'):'')+outline('pasteLink','Import link')+(profiles.length?outline('inboxP','Matches'):'')+'</div>'+
 noticeDesigner.entry()+deliveryLog.entry()+
 (loaded?'<div class="prHead"><b>Profiles</b>'+button('fromSaved','Use saved view',false,'erase')+'</div>'+
 (profiles.map((p,i)=>row(p,i,false)).join('')||'<p class="small">Create a profile from scratch or tap Notify in Alerts to use the current search.</p>')+
 '<div class="prHead"><b>Groups</b>'+(profiles.length?button('newG','New group',false,'erase'):'')+'</div>'+
 (groups.map((g,i)=>row(g,i,true)).join('')||'<p class="small">Bundle profiles to share them or pause them together.</p>')+
 '<p class="small">Any active profile can trigger a push. An event matching several profiles is sent once per device. A grouped profile needs at least one of its groups on.</p>':'')+
 (subscribed&&ready?'<div class="prActions">'+(test?outline('testDevice','Send test'):'')+button('confirmOff','Unsubscribe',false,'erase')+'</div>':'');
}
function beginProfile(s,name='',i=-1,enabled=true){
 profileDraft={name,i,enabled,rev:profileSet.rev};
 registerValues(s);startEditor(true,{...clear(),...compactRule(s)},i<0?'browse':'');
}
function profileIntro(){
 return '<label class="field"><input id="profileName" aria-label="Profile name" maxlength="80" placeholder="Profile name" value="'+esc(profileDraft.name)+'"></label><label class="withnews"><input id="profileEnabled" type="checkbox" '+(profileDraft.enabled?'checked':'')+'>Enable on this device</label>'+
 '<p class="small">Counts cover 7 days. Push applies to future events, without the view’s dates or sort order. Values within each filter match any selection. All filters must match.</p><div class="transfer">'+button('copyBrowse','Use current alert filters')+button('recommend','Recommended')+'</div>';
}
function profileError(t){
 const el=$('profileError')||$('ruleIssue');
 if(el&&$('modal').open){el.textContent=t;el.scrollIntoView({block:'nearest'})}else toast(t);
}
async function changeProfiles(set,message='Changes saved',navigate=false){
 if(profileBusy)return;
 const modal=$('modal'),old=modal.firstChild;
 profileBusy=true;
 try{
  await device.commit(set);
  if(modal.firstChild===old&&modal.open)modal.close();
  if(navigate){history.replaceState(null,'',location.pathname);go('settings')}
  toast(message);
 }catch(e){profileError(e.message)}finally{profileBusy=false}
}
function saveProfile(){
 const {i,enabled,rev}=profileDraft,name=profileDraft.name.trim(),set=clone(profileSet);
 if(i>=0&&rev!==set.rev)return profileError('Profiles changed. Reopen the editor.');
 if(edit.query.trim()&&!words(edit.query))return profileError('Use letters or numbers in search keywords.');
 if(!name||set.profiles.some((p,j)=>j!==i&&p.name.toLowerCase()===name.toLowerCase()))return profileError('Enter a unique profile name.');
 const old=set.profiles[i],r=compactRule(edit);
 const p={id:old?.id||newId(),name,enabled,rule:r};
 if(old?.legacy&&JSON.stringify(r)===JSON.stringify(compactRule(ruleOf(old)))){delete p.rule;p.legacy=true}
 if(i<0)set.profiles.push(p);else set.profiles[i]=p;
 changeProfiles(set,'Profile saved',screen!=='settings');
}
const problemLine='<p id="profileError" role="alert" class="small amber"></p>';
function editGroup(i){
 const g=profileSet.groups[i];
 showModal(g?'Edit group':'New group','<label class="field"><input id="groupName" placeholder="Group name" aria-label="Group name" maxlength="80" value="'+esc(g?.name)+'"></label>'+
 '<label class="withnews"><input type="checkbox" id="groupOn" '+(g?.enabled===false?'':'checked')+'>Enable group</label><p class="small">Select profiles to include. Paused profiles stay paused. A profile removed from its last paused group stays paused.</p>'+
 profileSet.profiles.map(p=>'<label class="member"><input type="checkbox" name="members" value="'+esc(p.id)+'" '+(g?.members.includes(p.id)?'checked':'')+'><span>'+esc(p.name)+'<small>'+esc(describe(ruleOf(p)))+'</small></span></label>').join('')+
 problemLine+primary('saveG:'+i,'Save group'));
}
function avoidWake(set){
 const before=new Set(activeProfiles().map(p=>p.id));
 for(const p of set.profiles)if(!before.has(p.id)&&!set.groups.some(g=>g.members.includes(p.id)))p.enabled=false;
}
function saveGroup(i){
 const name=$('groupName').value.trim(),enabled=$('groupOn').checked,members=[...$('modal').querySelectorAll('[name=members]:checked')].map(c=>c.value);
 const set=clone(profileSet);
 if(!members.length||!name||set.groups.some((g,j)=>j!==i&&g.name.toLowerCase()===name.toLowerCase()))return profileError('Use a unique name and select at least one profile.');
 const g={id:set.groups[i]?.id||newId(),name,enabled,members};
 if(i<0)set.groups.push(g);else set.groups[i]=g;
 avoidWake(set);changeProfiles(set,'Group saved');
}
function viewRow(v,i){
 return '<div class="viewrow"><div class="split">'+button('view:'+i,'<span class="grow"><b>'+esc(v.name)+'</b><small>'+esc(rangeName(v.rule))+' · '+esc(describe(v.rule))+'</small></span>'+ic('chevron-right'),false,'option')+'</div><div class="prActions">'+button('promote:'+i,ic('bell')+'Create profile',false,'erase')+button('shareV:'+i,ic('share-2')+'Share',false,'erase')+control('renameV:'+i,'settings-2','Rename view')+control('remove:'+i,'x','Remove saved view')+'</div></div>';
}
function chooseRule(saved){
 const list=saved?options.views:profileSet.profiles;
 showModal(saved?'Use a saved view':'Use a profile',list.map((x,i)=>button((saved?'promote:':'pickP:')+i,'<span class="grow wrap">'+esc(x.name)+'<small>'+esc(describe(saved?x.rule:ruleOf(x)))+'</small></span>'+ic('chevron-right'),false,'option')).join('')||'<p class="small">No '+(saved?'saved views yet. Use Save view in Alerts.':'profiles yet. Tap Notify in Alerts.')+'</p>');
}
function saveCopy(name,rule){
 const saved={name:uniqueName(name,options.views),rule:clone(rule)};
 options.views.push(saved);if(!save()){options.views.pop();return profileError('Storage unavailable.')}
 $('modal').close();history.replaceState(null,'',location.pathname);go('saved');toast('View saved');
}

function prepareShare(type,x){
 const item=p=>({name:p.name,rule:compactRule(ruleOf(p))});
 const out={v:1,type,name:x.name};
 if(type==='group')out.profiles=profileSet.profiles.filter(p=>x.members.includes(p.id)).map(item);
 else if(type==='profile')out.rule=item(x).rule;
 else{
  const {range,from,to,sort}=x.rule;
  out.rule={...compactRule(x.rule),range,sort,...(range==='custom'?{from,to}:{})};
 }
 return out;
}
function validateShared(x){
 const check=v=>{if(!v)throw Error('Invalid shared filters.')};
 const txt=(s,n)=>typeof s==='string'&&s.trim()&&s.length<=n&&!/[\x00-\x1f\x7f]/.test(s);
 function item(p,view=false){
  check(txt(p.name,80));const r=p.rule;
  check(['all','news','vulnerability'].includes(r.kind)&&['all','fresh','updates'].includes(r.event)&&typeof r.includeNews==='boolean'&&(r.query===''||txt(r.query,480))&&r.filters&&typeof r.filters==='object'&&!Array.isArray(r.filters));
  for(const [k,vs] of Object.entries(r.filters)){
   check(Object.hasOwn(fieldMap,k));
   if(k==='audience'){check(txt(vs,240));continue}
   check(Array.isArray(vs)&&vs.length&&vs.length<=100);
   for(const v of vs)check(txt(v,240)&&(k==='vendor'?v.length<=100:k==='days'?/^(unknown|0|[1-9]\d{0,5})$/.test(v):k==='sector'&&v.startsWith('sector:')?v.length>7:Object.hasOwn(fieldMap[k][2],v)));
  }
  const rule=compactRule(r);
  if(view){
   check(Object.hasOwn(ranges,r.range)&&typeof r.range==='string'&&sorts.includes(r.sort));
   Object.assign(rule,{range:r.range,sort:r.sort,from:'',to:'',pinned:true});
   if(r.range==='custom'){
    for(const k of ['from','to']){check(typeof r[k]==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(r[k])&&day(Date.parse(r[k]))===r[k]);rule[k]=r[k]}
    check(rule.from<=rule.to);
   }
  }
  return {name:p.name.trim(),rule};
 }
 check(x.v===1&&['view','profile','group'].includes(x.type)&&txt(x.name,80));
 if(x.type!=='group')return {type:x.type,...item(x,x.type==='view')};
 check(Array.isArray(x.profiles)&&x.profiles.length>0&&x.profiles.length<=64);
 return {type:'group',name:x.name.trim(),profiles:x.profiles.map(p=>item(p))};
}
function shareSummary(x){
 return '<div class="prPreview"><b>'+esc(x.name)+'</b>'+(x.type==='view'?'<small>'+esc(rangeName(x.rule))+' · '+esc(x.rule.sort)+'</small>':'')+
 (x.profiles||[x]).map(p=>'<div>'+(x.profiles?'<strong>'+esc(p.name)+'</strong>':'')+'<small>'+esc(describe(p.rule))+'</small></div>').join('')+'</div>';
}
async function encodeShare(x){
 validateShared(x);
 let bytes=new TextEncoder().encode(JSON.stringify(x)),tag='r';
 if(bytes.length>48000)throw Error();
 if(bytes.length>300&&window.CompressionStream){
  bytes=new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());tag='z';
 }
 const u=new URL('./',location.href);
 u.hash='import='+tag+btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 return u.href;
}
async function shareFilters(type,x){
 const payload=prepareShare(type,x);
 try{
  transferUrl=await encodeShare(payload);
  showModal('Share '+type,shareSummary(payload)+'<p class="small">Anyone with the link can read these names, keywords and filters. The link is a snapshot. Device details and notification settings stay private.</p>'+
   (transferUrl.length>2000?'<p class="small amber">Long link. If your messenger cuts it off, copy the entire link into Import link.</p>':'')+
   '<div class="prActions">'+primary('copyFilters','Copy link')+(navigator.share?outline('sendFilters',ic('share-2')+'Share'):'')+'</div>');
 }catch{showModal('Unable to share','<p>Check the names and filters or share fewer profiles at once.</p>')}
}
function syncImport(){
 const btn=$('modal').querySelector('[data-do="acceptFilters"]');
 if(!btn||transferData?.type==='view')return;
 btn.disabled=!device.isLoaded();btn.textContent=btn.disabled?'Checking this device…':'Import paused';
}
async function previewImport(link){
 try{
  const u=new URL(link),code=u.hash.slice(8);
  if(u.origin!==location.origin||u.pathname!==new URL('./',location.href).pathname||!u.hash.startsWith('#import=')||code.length>67000||!/^([zr])[a-zA-Z0-9_-]+$/.test(code))throw Error();
  let bytes=Uint8Array.from(atob(code.slice(1).replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
  if(code[0]==='z'){
   const reader=new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')).getReader(),buf=new Uint8Array(48000);
   let pos=0;
   while(true){
    const {value,done}=await reader.read();if(done)break;
    if(pos+value.length>buf.length){await reader.cancel();throw Error()}
    buf.set(value,pos);pos+=value.length;
   }
   bytes=buf.slice(0,pos);
  }
  if(bytes.length>48000)throw Error();
  transferData=validateShared(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));
  const view=transferData.type==='view';
  showModal('Shared '+transferData.type,shareSummary(transferData)+'<p class="small">'+(view?'Save a separate copy on this device. You can create a notification profile from Saved.':transferData.type==='group'?'This group starts paused. Turning it on will activate all its copied profiles.':'This profile starts paused. Enable it in Settings.')+' Existing filters are kept.</p>'+problemLine+primary('acceptFilters',view?'Save view':'Import paused'));syncImport();
 }catch{showModal('Cannot open link','<p>Check the link is complete and from this app. Use a current browser for compressed links.</p>'+outline('pasteLink','Try another link'))}
}
function acceptFilters(){
 const x=transferData;
 if(x.type==='view'){registerValues(x.rule);return saveCopy(x.name,x.rule)}
 const set=clone(profileSet),members=[];
 for(const item of x.profiles||[x]){
  registerValues(item.rule);
  const id=newId();members.push(id);
  set.profiles.push({id,name:uniqueName(item.name,set.profiles),enabled:x.type==='group',rule:item.rule});
 }
 if(x.type==='group')set.groups.push({id:newId(),name:uniqueName(x.name,set.groups),enabled:false,members});
 changeProfiles(set,'Imported paused',true);
}
function profileAction(action){
 const [op,key]=action.split(':'),i=Number(key),p=profileSet.profiles[i],g=profileSet.groups[i],v=options.views[i],m=$('modal');
 const isGroup=op.endsWith('G'),noun=isGroup?'group':'profile',item=isGroup?g:p;
 switch(op){
 case 'enableDevice':case 'reconnectDevice':case 'pushHelp':device.manage(op);break;
 case 'appearance':noticeDesigner.open(i);break;
 case 'newP':beginProfile(clear(),'',-1,!device.unavailable());break;
 case 'editP':beginProfile(ruleOf(p),p.name,i,p.enabled);break;
 case 'dupP':beginProfile(ruleOf(p),uniqueName(p.name,profileSet.profiles),-1,false);break;
 case 'newG':editGroup(-1);break;
 case 'editG':editGroup(i);break;
 case 'saveG':saveGroup(i);break;
 case 'toggleG':case 'toggleP':{
  const set=clone(profileSet);(isGroup?set.groups:set.profiles)[i].enabled=!item.enabled;
  changeProfiles(set);break}
 case 'menuP':case 'menuG':
  showModal(nice(noun)+' actions','<p class="wrap">'+esc(item.name)+'</p>'+button('edit'+op.at(-1)+':'+i,'Edit '+noun,false,'option')+
  (isGroup?'':button('appearance:'+i,noticeDesigner.label(),false,'option'))+
  (isGroup?'':[['browseP','Show in Alerts'],['toView','Save as view'],['dupP','Duplicate profile'],['matchesP','Preview matches']].map(([a,t])=>button(a+':'+i,t,false,'option')).join(''))+
  button('remove'+op.at(-1)+':'+i,'Delete '+noun,false,'option'));break;
 case 'removeP':case 'removeG':
  showModal('Delete '+noun+'?','<p class="wrap">'+esc(item.name)+'</p><p class="small">'+(isGroup?'Profiles will remain. Profiles losing their only paused group will stay paused.':'This removes the profile from all groups. Empty groups will be removed.')+'</p>'+problemLine+primary('del'+op.at(-1)+':'+i,'Delete '+noun));break;
 case 'delP':case 'delG':{
  const set=clone(profileSet);
  if(isGroup){set.groups.splice(i,1);avoidWake(set)}
  else{set.profiles.splice(i,1);for(const group of set.groups)group.members=group.members.filter(id=>id!==p.id);set.groups=set.groups.filter(group=>group.members.length)}
  changeProfiles(set);break}
 case 'toView':saveCopy(p.name,{...clear(),...compactRule(ruleOf(p)),range:'all'});break;
 case 'browseP':m.close();browse={...clear(),...compactRule(ruleOf(p)),range:'all'};go('feed');break;
 case 'matchesP':inbox(p);break;
 case 'inboxP':inbox();break;
 case 'pickP':Object.assign(edit,compactRule(ruleOf(p)));renderEditor();break;
 case 'fromSaved':chooseRule(true);break;
 case 'promote':beginProfile(v.rule,uniqueName(v.name,profileSet.profiles),-1,!device.unavailable());break;
 case 'renameV':showModal('Rename view','<label class="field"><input id="renameView" aria-label="View name" maxlength="80" value="'+esc(v.name)+'"></label>'+problemLine+primary('updateV:'+i,'Save name'));break;
 case 'updateV':{
  const name=$('renameView').value.trim(),old=v.name;
  if(!name||options.views.some(w=>w!==v&&w.name.toLowerCase()===name.toLowerCase()))profileError('Choose a unique name.');
  else{v.name=name;if(save()){m.close();list()}else{v.name=old;profileError('Storage unavailable.')}}
  break}
 case 'shareV':shareFilters('view',v);break;
 case 'shareP':shareFilters('profile',p);break;
 case 'shareG':shareFilters('group',g);break;
 case 'pasteLink':showModal('Import link','<label class="field"><input id="importLink" type="url" placeholder="Paste a Cyber Alerts link" aria-label="Shared link"></label><p class="small">Review the filters before saving.</p>'+primary('previewLink','Preview'));break;
 case 'previewLink':previewImport($('importLink').value.trim());break;
 case 'acceptFilters':acceptFilters();break;
 case 'copyFilters':copy(transferUrl);break;
 case 'sendFilters':navigator.share({title:'Cyber Alerts filters',url:transferUrl}).catch(e=>{if(e.name!=='AbortError')copy(transferUrl)});break;
 default:return false;
 }
 return true;
}
