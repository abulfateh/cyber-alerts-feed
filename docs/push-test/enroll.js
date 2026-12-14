'use strict';
const el=id=>document.getElementById(id);
let bundle='';
const show=s=>el('status').textContent=s;
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const supported=isSecureContext&&'serviceWorker' in navigator&&'PushManager' in window&&'Notification' in window&&!!crypto.subtle;
if(supported){
  el('enroll').disabled=false; el('remove').disabled=false;
  show('Ready. Private keys are generated on your phone, not sent by this page.');
}else show('Open the HTTPS test page in Android Chrome. Downloaded HTML cannot enroll.');
el('enroll').addEventListener('click',async()=>{
  el('enroll').disabled=true;
  try{
    if(window.top!==window)throw Error('Preview detected. Paste this page’s link into Chrome directly.');
    const before=Notification.permission;
    const result=before==='granted'?before:await Notification.requestPermission();
    if(result!=='granted'){
      const label='Permission: '+before+' → '+result+'. ';
      throw Error(result==='denied'
        ?label+'In Chrome, go to Settings → Site settings → All sites → abulfateh.github.io and allow Notifications or reset this site’s permissions.'
        :label+'Chrome did not grant this request. Open a regular Chrome tab (not Incognito or an app preview), and look under the address bar for the prompt.');
    }
    await navigator.serviceWorker.register('./push-worker.js',{scope:'./'});
    const reg=await navigator.serviceWorker.ready;
    if(await reg.pushManager.getSubscription())throw Error('Already enrolled. Use Remove phone subscription to reset this pilot if you lost the secret.');
    const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
    const raw=new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey));
    const privateJwk=await crypto.subtle.exportKey('jwk',pair.privateKey);
    const subscription=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:raw});
    bundle=JSON.stringify({publicKey:encode(raw),privateKey:privateJwk.d,subscription:subscription.toJSON()});
    el('copy').disabled=false;
    show('Enrolled. Copy the secret to GitHub Actions secrets. Keep this tab open until you have copied it.');
  }catch(e){show(e.message||'Could not enroll.');}finally{el('enroll').disabled=false;}
});
el('copy').addEventListener('click',async()=>{
  if(!bundle)return;
  try{await navigator.clipboard.writeText(bundle);show('Copied. Paste only into the GitHub Actions secret named PUSH_PILOT.');}
  catch{el('fallback').hidden=false;el('fallback').open=true;el('value').value=bundle;el('value').focus();el('value').select();}
});
el('remove').addEventListener('click',async()=>{
  try{
    const reg=await navigator.serviceWorker.getRegistration('./');
    await (await reg?.pushManager.getSubscription())?.unsubscribe();
    bundle='';el('value').value='';el('fallback').hidden=true;el('copy').disabled=true;
    show('Subscription removed from this browser. Delete the matching PUSH_PILOT secret in GitHub too.');
  }catch{show('Could not remove the browser subscription.');}
});

el('deviceTest').disabled=!supported;
el('deviceTest').addEventListener('click',async()=>{
  try {
    if(window.top!==window)throw Error('Open the installed app or paste this link into Chrome.');
    const before=Notification.permission;
    const after=before==='granted'?before:await Notification.requestPermission();
    if(after!=='granted')throw Error('Chrome permission: '+before+' → '+after+'. No notification sent. Installing the app does not override this permission.');
    await navigator.serviceWorker.register('./push-worker.js',{scope:'./'});
    const reg=await navigator.serviceWorker.ready;
    await reg.showNotification('Cyber Alerts permission check',{body:'Local check only. This was not sent by GitHub.',icon:'./icon-192.png',tag:'cyber-alerts-local-check'});
    show('Local notification requested. If you see it on the phone, tap Enroll this phone for the GitHub push test.');
  }catch(e){show(e.message||'The notification permission check could not complete.');}
});
