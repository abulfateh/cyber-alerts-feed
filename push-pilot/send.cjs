'use strict';
const webpush=require('web-push');
const base64url=(value,n)=>typeof value==='string'&&/^[A-Za-z0-9_-]+$/.test(value)&&Buffer.from(value,'base64url').length===n;
async function main(value,send=webpush.sendNotification){
  if(!value)throw Error('Enrollment required: add repository secret PUSH_PILOT first.');
  let p;try{p=JSON.parse(value);}catch{throw Error('PUSH_PILOT is not valid enrollment JSON.');}
  if(!base64url(p?.publicKey,65)||!base64url(p?.privateKey,32)||!base64url(p?.subscription?.keys?.p256dh,65)||!base64url(p?.subscription?.keys?.auth,16))throw Error('The enrollment keys are invalid.');
  let url;try{url=new URL(p.subscription.endpoint);}catch{throw Error('Invalid Android push subscription.');}
  if(url.origin!=='https://fcm.googleapis.com'||url.username||url.password||url.hash||url.pathname.length>1900||!/^\/(?:fcm\/send|wp)\//.test(url.pathname))throw Error('This pilot requires a Chrome Android push subscription.');
  const options={TTL:120,timeout:10000,vapidDetails:{subject:'https://abulfateh.github.io/cyber-alerts-feed/push-test/',publicKey:p.publicKey,privateKey:p.privateKey}};
  try{await send({endpoint:url.href,keys:p.subscription.keys},JSON.stringify({kind:'pilot_v1'}),options);}
  catch(e){const s=Number(e.statusCode);throw Error([404,410].includes(s)?'The subscription expired. Re-enroll on the phone and replace the secret.':s>=400&&s<=599?'Push provider returned HTTP '+s+'.':'Could not reach the push provider.');}
}
if(require.main===module)main(process.env.PUSH_PILOT).then(()=>console.log('Push service accepted the test. Confirm that the Android phone displayed it.')).catch(e=>{console.error(e.message);process.exitCode=1;});
module.exports={main};
