'use strict';
// A grouped vulnerability can split into several rows when only one CVE changes.
function restoreSplitBookmarks(){
 const rows=new Set(all.map(r=>r.id)),saved=new Set(options.saved);
 const split=new Set();
 for(const id of saved){
  if(typeof id==='string'&&!rows.has(id)&&/^CVE-\d+-\d+(?:_CVE-\d+-\d+)+$/i.test(id)){
   saved.delete(id);for(const part of id.split('_'))split.add(part);
  }
 }
 if(!split.size)return;
 for(const r of all)if(r.vuln&&r.ids.length&&r.ids.every(id=>split.has(id))){
  saved.add(r.id);for(const id of r.ids)split.delete(id);
 }
 options.saved=[...new Set([...saved,...split])];save();
}
const saveText=(en,ar)=>arabic?ar:en;
const followKeys=r=>r.vuln&&r.ids.length?r.ids:[r.id];
const followCache='cyber-alerts:followed:v1';
let followIndex=new Set(),saveBusy=false,openSaveRow;
try{followIndex=new Set(JSON.parse(localStorage.getItem(followCache))||[])}catch{}
const tracked=r=>followKeys(r).some(id=>followIndex.has(r.kind+':'+id));
function saveControl(r,action){
 const saved=options.saved.includes(r.id),watch=tracked(r),active=watch&&device.followState().active;
 const label=(watch?(active?saveText('Following','تتابع هذا التنبيه'):saveText('Check notifications','تحقّق من الإشعارات')):saved?saveText('Manage saved alert','إدارة التنبيه المحفوظ'):saveText('Save alert','حفظ التنبيه'))+' · '+r.label;
 return control(action,watch?'bell-ring':saved?'bookmark-check':'bookmark',esc(label),saved).replace('<button ','<button aria-haspopup="dialog" aria-pressed="'+saved+'" data-watch="'+(active?'on':watch?'check':'off')+'" ');
}
function syncMarkButtons(){
 const status=device.followState();
 if(status.verified){
  followIndex=new Set(status.items.map(f=>f.kind+':'+f.id));
  try{localStorage.setItem(followCache,JSON.stringify([...followIndex]))}catch{}
 }
 for(const b of document.querySelectorAll('button[data-watch]')){
  const action=b.dataset.do,r=action==='book'?selected:all[action.split(':')[1]];
  if(!r)continue;
  const t=document.createElement('template');t.innerHTML=saveControl(r,action);
  const next=t.content.firstElementChild;
  for(const a of next.attributes)if(b.getAttribute(a.name)!==a.value)b.setAttribute(a.name,a.value);
  if(b.innerHTML!==next.innerHTML)b.innerHTML=next.innerHTML;
 }
 if(!saveBusy&&openSaveRow&&$('modal').open&&$('modal').querySelector('.saveMenu')&&$('modal').querySelector('.saveMenu').dataset.watch!==String(tracked(openSaveRow)))saveMenu(openSaveRow);
}
function setSaved(r,on){
 const old=options.saved;if(old.includes(r.id)===on)return true;
 options.saved=on?[...old,r.id]:old.filter(id=>id!==r.id);
 if(!save()){options.saved=old;return false}
 if(!on&&screen==='saved'){
  const removed=selected===r;
  if(removed)$('workspace').classList.remove('reading');
  list(false,true);if(removed)reader();
 }
 syncMarkButtons();return true;
}
function saveMenu(r,warning=''){
 if(!r||saveBusy)return;
 openSaveRow=r;
 const t=saveText,saved=options.saved.includes(r.id),watch=tracked(r),m=$('modal');
 const choice=(op,icon,name,detail)=>'<button class="saveChoice" data-choice="'+op+'"><span>'+ic(icon)+'</span><span><strong>'+name+'</strong><small>'+detail+'</small></span>'+ic('chevron-right')+'</button>';
 let body='<div translate="no" class="saveMenu" data-watch="'+watch+'"><bdi dir="auto">'+esc(r.label)+'</bdi>';
 if(!saved&&!watch)body+=choice('save','bookmark',t('Save for later','حفظ للقراءة لاحقًا'),t('Add to Saved only.','أضفه إلى المحفوظات فقط.'));
 if(!watch)body+=choice('follow','bell-ring',saved?t('Follow updates','متابعة التحديثات'):t('Save &amp; follow','حفظ ومتابعة'),t('Notify me on this device when this alert changes.','أشعرني بكل تحديث لهذا التنبيه على هذا الجهاز.'));
 if(watch)body+=choice('stop','bookmark-check',t('Stop following','إيقاف المتابعة'),t('Keep this alert in Saved.','يبقى التنبيه في المحفوظات.'));
 if(saved||watch)body+=choice('remove','x',t('Remove from Saved','إزالة من المحفوظات'),watch?t('Also stop following this alert.','ستتوقف متابعة هذا التنبيه أيضًا.'):t('Remove this bookmark.','إزالة علامة الحفظ لهذا التنبيه.'));
 if(watch&&!device.followState().active&&!warning)warning=t('Check notification settings on this device.','تحقّق من إعدادات الإشعارات على هذا الجهاز.');
 body+='<p role="status">'+esc(warning)+'</p>'+(warning?button('settings',t('Notification settings','إعدادات الإشعارات'),false,'outline'):'')+'<small class="saveHint">'+t('Your notification profiles stay the same.','إعدادات الإشعارات العامة تظل كما هي.')+'</small></div>';
 showModal(watch?t('Following','متابعة التنبيه'):saved?t('Saved alert','تنبيه محفوظ'):t('Save alert','حفظ التنبيه'),body);
 const menu=m.querySelector('.saveMenu');
 menu.onclick=async e=>{
  const op=e.target.closest('[data-choice]')?.dataset.choice;
  if(!op||saveBusy)return;
  const here=()=>m.open&&menu.isConnected;
  saveBusy=true;menu.querySelectorAll('button').forEach(b=>b.disabled=true);
  menu.querySelector('p').textContent=t('Saving…','جارٍ الحفظ…');
  let issue='',message='',attempt=false;
  try{
   if(op!=='remove'&&!setSaved(r,true))throw Error('storage');
   if(op==='follow'||op==='stop'||(op==='remove'&&tracked(r))){
    attempt=true;
    await device.follow({ids:followKeys(r),kind:r.kind,on:op==='follow'});
   }
   if(op==='remove'&&!setSaved(r,false))throw Error('storage');
   message=op==='follow'?t('Saved · Following updates','تم الحفظ وتفعيل المتابعة'):op==='stop'?t('Following stopped · Still saved','توقفت المتابعة وبقي التنبيه محفوظًا'):op==='remove'?t('Removed from Saved','تمت الإزالة من المحفوظات'):t('Saved for later','تم الحفظ للقراءة لاحقًا');
  }catch(err){
   const state=device.followState();
   issue=err.message==='storage'?t('Could not save changes on this device.','تعذّر حفظ التغييرات على هذا الجهاز.'):
    op!=='follow'?t('Could not confirm that following stopped. The bookmark is still saved.','تعذّر تأكيد إيقاف المتابعة. ما زال التنبيه محفوظًا.'):
    state.install?t('Saved. Open the app from your Home Screen to follow.','تم الحفظ. افتح التطبيق من الشاشة الرئيسية لتفعيل المتابعة.'):
    window.Notification?.permission==='denied'?t('Saved. Allow notifications in browser settings to follow.','تم الحفظ. اسمح بالإشعارات من إعدادات المتصفح لتفعيل المتابعة.'):
    state.closed?t('Saved. New device registration is closed.','تم الحفظ. تسجيل أجهزة جديدة مغلق حاليًا.'):
    err.message==='Follow limit reached'?t('Saved. Stop following another alert first.','تم الحفظ. أوقف متابعة تنبيه آخر أولًا.'):
    t('Saved. Could not verify following. Check notification settings and try again.','تم الحفظ. تعذّر تأكيد المتابعة. تحقّق من إعدادات الإشعارات وحاول مجددًا.');
  }finally{saveBusy=false}
  if(issue){
   if(here())saveMenu(r,issue);else toast(issue);
   if(attempt&&window.Notification?.permission==='granted')device.load();
  }else{if(here())m.close();toast(message)}
 };
}
