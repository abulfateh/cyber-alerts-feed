'use strict';
const deliveryLog=(()=>{
 const tr=(en,ar)=>arabic?ar:en;
 const label=()=>tr('Notification history','سجل الإشعارات');
 const entry=()=>'<button id="openDeliveryLog" type="button" class="lookLink" translate="no">'+ic('history')+'<span>'+label()+'</span>'+ic('chevron-down')+'</button>';
 let generation=0,rows=[],busy=false,activeTest=null,message='',lastClear=false,available=false;
 const visible=()=>!!$('deliveryLog')&&$('modal').open;
 const scopeURL=new URL('./',location.href).href;
 async function historyRequest(op){
  const reg=await navigator.serviceWorker?.getRegistration(scopeURL);
  if(!reg?.active||reg.scope!==scopeURL)throw Error();
  return new Promise((resolve,reject)=>{
   const ch=new MessageChannel();
   const finish=data=>{
    clearTimeout(timer);ch.port1.close();
    if(data?.ok&&Array.isArray(data.rows))resolve(data.rows);else reject(Error());
   };
   const timer=setTimeout(finish,4500);
   ch.port1.onmessage=e=>finish(e.data);
   try{reg.active.postMessage({type:'cyber-history-'+op},[ch.port2])}catch{finish()}
  });
 }
 function clock(value,date=false){
  const fmt={hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'};
  if(date)Object.assign(fmt,{day:'numeric',month:'short'});
  return new Intl.DateTimeFormat(arabic?'ar-BH-u-nu-latn':'en-GB',fmt).format(value);
 }
 function status(){
  if(!activeTest)return message;
  if(!available)return tr('Reading local results…','جارٍ قراءة النتائج المحلية…');
  const matching=rows.filter(r=>r.pair===activeTest.pair);
  const n=pred=>new Set(matching.filter(pred).map(r=>r.part)).size;
  const accepted=activeTest.results.filter(s=>s==='accepted').length;
  const unknown=activeTest.results.includes('unknown');
  const metric=(caption,total)=>'<span><b dir="ltr">'+total+'/2</b>'+caption+'</span>';
  return '<div class="dlMetrics">'+metric(tr('Accepted','قبول الخدمة'),accepted)+
   metric(tr('Received','استلام الجهاز'),n(()=>true))+
   metric(tr('Display OK','نجاح طلب العرض'),n(r=>r.shownAt))+'</div>'+
   (unknown?tr('Some sends are unconfirmed.','تعذّر تأكيد بعض محاولات الإرسال.'):'');
 }
 function sync(){
  if(!visible())return;
  const btn=$('pairTest'),ok=device.canTest();
  btn.disabled=busy||!ok||!available;
  btn.textContent=busy?tr('Sending…','جارٍ الإرسال…'):tr('Send two test notifications','إرسال إشعارين تجريبيين');
  const hint=$('pairHint');
  hint.textContent=!ok&&!busy&&device.isLoaded()?tr('Connect push notifications on this device to test.','فعّل الإشعارات الفورية على هذا الجهاز للاختبار.'):
    tr('Only this device. One test every 5 minutes.','لهذا الجهاز فقط. اختبار واحد كل 5 دقائق.');
  const feedback=$('pairStatus');
  const next=status();
  if(feedback.dataset.status!==next){
   if(activeTest)feedback.innerHTML=next;else feedback.textContent=next;
   feedback.dataset.status=next;
  }
  feedback.hidden=!next;
 }
 function draw(){
  if(!visible())return;
  const list=$('receiptRows');
  const retry=$('logReload');
  retry.disabled=false;
  $('logClear').hidden=!available||!rows.length;
  $('logCount').textContent=available?tr('Recent','أحدث الإشعارات')+' · '+rows.length:tr('History unavailable','السجل غير متاح');
  if(!available)list.innerHTML='<p class="dlEmpty">'+tr('Check local storage or update the app, then refresh this list.','تحقّق من التخزين المحلي أو حدّث التطبيق ثم أعد تحميل السجل.')+'</p>';
  else if(!rows.length)list.innerHTML='<p class="dlEmpty">'+tr('New notifications will appear here.','ستظهر الإشعارات الجديدة هنا.')+'</p>';
  else list.innerHTML=rows.map(r=>{
   const tone=r.error?'failed':r.shownAt?'success':'pending';
   const state=r.error?tr('Display failed','تعذّر العرض'):r.shownAt?tr('Display request succeeded','نجح طلب العرض'):tr('Display unconfirmed','العرض غير مؤكّد');
   const reason=r.error?' · <bdi>'+esc(r.error)+'</bdi>':r.shownAt?' · <time dir="ltr">'+clock(r.shownAt)+'</time>':'';
   const title='<bdi>'+esc(r.title||'Cyber Alerts')+'</bdi>';
   const head=r.eventId&&/^evt-live-[A-Za-z0-9-]{1,150}$/.test(r.eventId)?'<button type="button" data-log-event="'+r.eventId+'">'+title+'</button>':title;
   return '<li class="dlItem '+tone+'"><div class="dlTitle">'+head+'</div><div class="dlTimes">'+tr('Received','الاستلام')+' · <bdi>'+clock(r.receivedAt,true)+'</bdi></div><div class="dlState">'+state+reason+'</div></li>';
  }).join('');
  sync();
 }
 async function read(clear=false){
  if(!visible())return;
  const num=++generation;
  $('logReload').disabled=true;
  try{
   const data=await historyRequest(clear?'clear':'read');
   if(num!==generation||!visible())return;
   rows=data;available=true;
  }catch{if(num!==generation||!visible())return;available=false}
  draw();
 }
 function open(){
  if(visible())return;
  lastClear=false;available=false;rows=[];
  showModal(label(),'<section id="deliveryLog" translate="no">'+
   '<div class="dlPair"><div class="dlTestIntro">'+ic('bell-ring')+'<strong>'+tr('Test delivery','اختبار الاستلام')+'</strong></div>'+
   '<p id="pairHint"></p><button type="button" class="primary" id="pairTest" disabled></button><div role="status" id="pairStatus" hidden></div></div>'+
   '<div class="dlToolbar"><strong id="logCount">'+tr('Loading…','جارٍ التحميل…')+'</strong>'+
   '<button id="logClear" type="button" hidden>'+tr('Clear','مسح')+'</button>'+
   '<button id="logReload" type="button" aria-label="'+tr('Refresh history','تحديث السجل')+'">'+ic('refresh-cw')+'</button></div>'+
   '<div id="dlConfirm" hidden><span>'+tr('Clear history on this device?','مسح السجل من هذا الجهاز؟')+'</span><button id="keepLog">'+tr('Cancel','إلغاء')+'</button><button id="eraseLog">'+tr('Clear','مسح')+'</button></div>'+
   '<p class="dlNote">'+tr('This device keeps up to 50 entries from the last 7 days. A successful display request doesn’t confirm you saw the notification.','يحتفظ هذا الجهاز بآخر 50 إشعارًا خلال 7 أيام. نجاح طلب العرض لا يؤكد أنك شاهدت الإشعار.')+'</p>'+
   '<ol id="receiptRows"></ol></section>');
  sync();read();
 }
 async function send(){
  if(busy||!available||!device.canTest())return;
  busy=true;activeTest=null;message='';sync();
  try{activeTest=await device.testPair()}
  catch(e){
   message=e.status===429?tr('Wait 5 minutes between tests.','انتظر 5 دقائق بين الاختبارات.'):
    e.status===409?tr('Update the app and try again.','حدّث التطبيق وحاول مجددًا.'):
    e.status===401?tr('Reconnect this device before testing.','أعد ربط الجهاز قبل الاختبار.'):
    e.status===403?tr('The service has disabled tests.','خدمة الاختبار معطلة.'):
    tr('Could not confirm sending. Check the history below.','تعذّر تأكيد الإرسال. راجع السجل أدناه.');
  }finally{busy=false;sync();read()}
 }
 document.addEventListener('click',e=>{
  const b=e.target.closest('button');
  if(!b)return;
  if(b.id==='openDeliveryLog'){open();return}
  if(!visible()||!b.closest('#deliveryLog'))return;
  if(b.dataset.logEvent){$('modal').close();route(b.dataset.logEvent);return}
  if(b.id==='pairTest')send();
  if(b.id==='logReload')read();
  if(b.id==='logClear'){$('dlConfirm').hidden=false;$('keepLog').focus()}
  if(b.id==='keepLog'){$('dlConfirm').hidden=true;$('logClear').focus()}
  if(b.id==='eraseLog'&&!lastClear){
   lastClear=true;activeTest=null;message='';$('dlConfirm').hidden=true;
   read(true).finally(()=>{lastClear=false;read()});
  }
 });
 navigator.serviceWorker?.addEventListener('message',e=>{
  if(e.data?.type==='cyber-history-changed'&&!lastClear)read();
 });
 document.addEventListener('visibilitychange',()=>{if(!document.hidden)read()});
 navigator.serviceWorker?.addEventListener('controllerchange',()=>read());
 return {entry,open,sync};
})();
