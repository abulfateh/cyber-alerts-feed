'use strict';
const noticeDesigner=(()=>{
 const tr=(en,ar)=>arabic?ar:en;
 const names={compact:['Compact','مختصر'],detailed:['Detailed','مفصّل'],custom:['Custom','مخصّص']};
 const fields={severity:['Severity','الخطورة'],headline:['Headline','العنوان'],exploit:['Exploitation','الاستغلال'],exposure:['Exposure','التعرّض'],kev:['KEV deadline','مهلة KEV'],cve:['CVE ID','معرّف CVE'],score:['CVSS score','درجة CVSS'],sector:['Sector','القطاع']};
 const modeName=k=>tr(...(names[k]||names.detailed));
 let current={base:pushLook.initial(),profiles:{}},draft,scope='',sample='new',busy=false;
 const loaded=pushLook.get('settings').then(v=>{if(v?.base&&v.profiles)current=v}).catch(()=>{});
 const inherited=()=>!!scope&&!Object.hasOwn(draft.profiles,scope);
 const active=()=>pushLook.use(draft,scope);
 const label=()=>tr('Notification appearance','مظهر الإشعارات');
 function entry(){
  return '<button class="lookLink" data-do="appearance" translate="no">'+ic('sliders-horizontal')+'<span>'+label()+'</span>'+ic('chevron-down')+'</button>';
 }
 function example(){
  const news=sample==='news';
  const due=new Date(Date.now()+3*86400000).toISOString().slice(0,10);
  return {type:news?'news':'vulnerability',info:news?
   {kind:'newAlerts',subject:'Atlas',headline:'Company confirms a data breach affecting customer records',ar:'الشركة تؤكد تسرّب بيانات من سجلات العملاء',sector:tr('Finance','القطاع المالي')}:
   {subject:'Atlas Gateway',kind:sample==='new'?'newAlerts':'materialUpdates',severity:sample==='new'?'Critical':'High',headline:sample==='new'?'Security update available for exposed gateways':'Vendor confirms active exploitation',ar:sample==='new'?'تحديث أمني متاح للبوابات المكشوفة للإنترنت':'الشركة تؤكد استغلال الثغرة فعليًا',exploit:'confirmed_in_the_wild',exposure:'usually_internet_facing',listed:true,due,cve:'CVE-0000-1234',score:9.4,sector:tr('Technology','التقنية')}};
 }
 function preview(){
  const value=pushLook.format(example(),active(),arabic);
  $('lookPreview').innerHTML='<div class="lookSource"><span class="lookDot"></span>Cyber Alerts<span>'+tr('Now','الآن')+'</span></div><b>'+esc(value.title)+'</b><p>'+esc(value.body).replace('CVE-0000','CVE-20XX')+'</p>'+
  (value.actions.length?'<div class="lookButtons">'+value.actions.map(a=>'<span>'+a.title+'</span>').join('')+'</div>':'');
 }
 function draw(){
  const o=active(),useDefault=inherited(),profiles=profileSet.profiles;
  const row=(value,text)=>'<option value="'+esc(value)+'" '+(value===scope?'selected':'')+'>'+esc(text)+'</option>';
  const choices=(key,values,selected)=>'<div class="seg">'+values.map(([v,name])=>'<button type="button" data-look="'+key+'" value="'+v+'" aria-pressed="'+(v===selected)+'" data-on="'+(v===selected)+'">'+name+'</button>').join('')+'</div>';
  const check=(key,txt,checked)=>'<label><input type="checkbox" data-look="'+key+'" '+(checked?'checked':'')+'><span>'+txt+'</span></label>';
  const root=$('lookRoot');
  root.innerHTML=(profiles.length?'<label class="lookSelect">'+tr('Apply to','تطبيق على')+'<select id="lookScope" data-look="scope">'+row('',tr('Device default','الإعداد الافتراضي للجهاز'))+profiles.map(p=>row(p.id,p.name)).join('')+'</select></label>':'')+
  (scope?'<div class="lookDefault">'+check('inherit',tr('Use device default','استخدام الإعداد الافتراضي للجهاز'),useDefault)+'</div>':'')+
  '<div class="lookHint">'+tr('Sample preview','معاينة توضيحية')+'</div>'+
  choices('sample',[['new',tr('New','جديد')],['update',tr('Update','تحديث')],['news',tr('News','خبر')]],sample)+
  '<div id="lookPreview" aria-live="polite"></div>'+
  '<fieldset '+(useDefault?'disabled':'')+'><legend>'+tr('Style','النمط')+'</legend>'+
  choices('mode',Object.keys(names).map(k=>[k,modeName(k)]),o.mode)+
  (o.mode==='custom'?'<div class="lookFields">'+pushLook.fields.map(k=>check(k,tr(...fields[k]),o.fields.includes(k))).join('')+'</div>':'')+
  '<div class="lookDefault">'+check('actions',tr('Show View and Save where supported','إظهار زرّي العرض والحفظ عند توفر الدعم'),o.actions!==false)+'</div></fieldset>'+
  '<p class="small">'+tr('Only available details appear. Your device controls the header and may shorten the message.','تظهر التفاصيل المتاحة فقط. يتحكّم الجهاز في الترويسة وقد يختصر النص.')+
  (profiles.length>1?' '+tr('The first matching profile sets the style.','يُطبّق نمط أول ملف مطابق.'):'')+'</p>'+
  '<div id="lookError" role="alert" class="small amber"></div><div class="lookFoot"><button data-look="reset">'+tr('Reset','إعادة ضبط')+'</button><button class="primary" data-look="save">'+tr('Save appearance','حفظ المظهر')+'</button></div>';
  preview();
 }
 function redraw(key,v){
  const pos=$('modal').scrollTop;
  draw();$('modal').scrollTop=pos;
  const inputs=[...$('lookRoot').querySelectorAll('[data-look]')];
  inputs.find(el=>el.dataset.look===key&&(el.tagName!=='BUTTON'||el.value===v))?.focus({preventScroll:true});
 }
 async function onChange(e){
  const node=e.target.closest('[data-look]');
  if(!node||busy||node.disabled||node.matches(':disabled')||(e.type==='click')!==(node.tagName==='BUTTON'))return;
  const k=node.dataset.look,v=node.value,o=active();
  if(k==='save'){
   busy=true;node.disabled=true;const owner=$('lookRoot');
   try{
    await pushLook.put('settings',draft);current=draft;
    if(owner===$('lookRoot')&&$('modal').open){$('modal').close();toast(tr('Appearance saved','تم حفظ المظهر'))}
   }catch{if($('lookError'))$('lookError').textContent=tr('Could not save. Check browser storage.','تعذّر الحفظ. تحقّق من مساحة تخزين المتصفح.')}
   finally{busy=false;node.disabled=false}
   return;
  }
  if(k==='scope')scope=v;
  else if(k==='sample')sample=v;
  else if(k==='reset'){if(scope)delete draft.profiles[scope];else draft.base=pushLook.initial()}
  else if(k==='inherit'){if(node.checked)delete draft.profiles[scope];else Object.defineProperty(draft.profiles,scope,{value:clone(draft.base),enumerable:true,writable:true,configurable:true})}
  else if(k==='mode')o.mode=v;
  else if(k==='actions'){o.actions=node.checked;preview();return}
  else if(pushLook.fields.includes(k)){
   if(!node.checked&&o.fields.length===1){node.checked=true;$('lookError').textContent=tr('Keep at least one detail.','اختر تفصيلًا واحدًا على الأقل.');return}
   o.fields=pushLook.fields.filter(x=>x===k?node.checked:o.fields.includes(x));$('lookError').textContent='';preview();return
  }
  redraw(k,v);
 }
 async function open(i){
  await loaded;scope=profileSet.profiles[i]?.id||'';draft=clone(current);sample='new';
  showModal(label(),'<div id="lookRoot" translate="no"></div>');
  draw();$('lookRoot').onclick=onChange;$('lookRoot').onchange=onChange;
 }
 return {entry,open,label};
})();
