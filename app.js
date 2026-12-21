'use strict';
const $=id=>document.getElementById(id), nav=document.querySelector('nav');
const names=['銀行','公家機關','公司行號','公會','其他','全部名片'];
const shapes={
lock:'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
eye:'M2 12Q12 -2 22 12Q12 26 2 12Z M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
arrow:'M3 12h17m-7-7 7 7-7 7',shield:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6Z M8 12l3 3 5-6',
search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',x:'M5 5l14 14M19 5 5 19',
copy:'M8 8h12v13H8z M4 16H3V3h12v2',save:'M12 2v13m-5-5 5 5 5-5M4 15v6h16v-6',
0:'M2 8l10-6 10 6ZM5 11v7m5-7v7m4-7v7m5-7v7M2 21h20',
1:'M3 21h18M5 21V11h14v10M9 21v-6h6v6M3 11l9-6 9 6M12 5V1h5v2h-5',
2:'M3 21h18M4 21V3h10v18m0-12h6v12M8 7h2M8 11h2M8 15h2',
3:'M14 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M2 21a8 7 0 0 1 16 0 M17 5q6 3 0 6M19 15q3 1 3 5',
4:'M3 4h7l2 3h9v13H3Z',5:'M2 5h20v14H2zM10 10a2 2 0 1 1-4 0 2 2 0 1 1 4 0M5 16q3-5 6 0m3-6h5m-5 4h4',
next:'M9 5l7 7-7 7',prev:'M15 5l-7 7 7 7'};
function icon(n){const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('aria-hidden','true');let p=document.createElementNS(s.namespaceURI,'path');p.setAttribute('d',shapes[n]);s.append(p);return s}
document.querySelectorAll('[data-icon]').forEach(el=>el.append(icon(el.dataset.icon)));
const node=(tag,cls='',text='')=>{const e=document.createElement(tag);e.className=cls;e.textContent=text;return e};
function btn(label,fn){const e=node('button','',label);e.onclick=fn;return e}
const norm=v=>v.normalize('NFKC').toLowerCase().replace(/臺/g,'台').replace(/[\s()－+.\-]/g,'');
const fmt=n=>n.toLocaleString('en-US');
let records=[],visible=[],key,cat=5,page=1,current,photoUrl,generation=0,notifyTimer;
const cache=new Map(),perPage=15;
async function load(path){
 const resp=await fetch('./'+path+'.bin'+(path==='index'?'?v='+document.querySelector('time.updated').dateTime.replace(/\D/g,'').slice(0,12):''));if(!resp.ok)throw new Error('fetch');return new Uint8Array(await resp.arrayBuffer())
}
async function openKey(pass,salt){
 const subtle=crypto.subtle, aes={name:'AES-GCM',length:256};
 const material=await subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveKey']);
 if(!/^\d{8}$/.test(pass)){
  return subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},material,aes,false,['decrypt']);
 }
 const box=Uint8Array.from(atob('f/AlPCPErRpVglX8pqAQjkwbrA/h9O6FtRqbKUfKkjl0doe8hO+DjYr0bvXqoKI5g5HUH3b3eofPUwD6FCvqk8f+V/nyMCE9UX1I8g=='),v=>v.charCodeAt(0));
 const protector=await subtle.deriveKey({name:'PBKDF2',hash:'SHA-512',salt:box.slice(0,16),iterations:3500000},material,aes,false,['unwrapKey']);
 return subtle.unwrapKey('raw',box.slice(28),protector,{name:'AES-GCM',iv:box.slice(16,28),additionalData:salt},aes,false,['decrypt']);
}
async function decrypt(k,b){return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},k,b.slice(12)))}
$('eye').onclick=()=>{let show=$('pass').type==='password';$('pass').type=show?'text':'password';$('eye').setAttribute('aria-label',show?'隱藏密碼':'顯示密碼');$('eye').setAttribute('aria-pressed',String(show))};
// Store only a non-exportable Web Crypto key after successful decryption.
const deviceStore='yanwei-cards:'+location.pathname.replace(/index\.html$/,'');
const rememberPeriod=30*24*60*60*1000;
let usingSaved=false;
function deviceKey(action,entry){
 return new Promise((resolve,reject)=>{
  const opening=indexedDB.open(deviceStore,1);
  let stopped=false,db;
  const timeout=setTimeout(()=>fail(),5000);
  function fail(){stopped=true;clearTimeout(timeout);db?.close();reject(new Error('storage'))}
  opening.onupgradeneeded=()=>opening.result.createObjectStore('access');
  opening.onerror=opening.onblocked=fail;
  opening.onsuccess=()=>{
   db=opening.result;
   if(stopped){db.close();return}
   try{
    const tx=db.transaction('access',action==='read'?'readonly':'readwrite');
    const store=tx.objectStore('access');
    const request=action==='read'?store.get('book'):action==='save'?store.put(entry,'book'):store.delete('book');
    tx.onabort=fail;
    tx.oncomplete=()=>{clearTimeout(timeout);db.close();resolve(request.result)};
   }catch{fail()}
  }
 });
}
function validDeviceKey(entry){
 return entry?.key?.type==='secret'&&entry.key.extractable===false&&entry.key.algorithm.name==='AES-GCM'&&
  Number.isFinite(entry.expires)&&entry.expires>Date.now()&&entry.expires<=Date.now()+rememberPeriod;
}
function showSaved(saved){
 usingSaved=saved;
 $('manual').hidden=saved;
 $('saved').hidden=!saved;
 $('pass').disabled=saved;
 $('pass').required=!saved;
 $('remember').checked=false;
 $('intro').textContent=saved?'此瀏覽器已記住密碼，可直接開啟名片簿。':'輸入分享密碼，查詢聯絡資料與名片。';
}
function storageUnavailable(){
 $('hint').dataset.unavailable='yes';
 $('remember').checked=false;
 $('remember').disabled=true;
 $('hint').textContent='此瀏覽器無法記住密碼，仍可輸入密碼開啟。';
}
const cannotForget='無法清除記錄，請清除此網站的瀏覽資料。';
async function forgetSaved(){
 $('forget').disabled=true;
 try{
  await deviceKey('forget');
  showSaved(false);
  $('error').textContent='';
  $('pass').focus();
 }catch{$('error').textContent=cannotForget}
 finally{$('forget').disabled=false}
}
$('forget').onclick=forgetSaved;
async function checkDevice(){
 $('enter').disabled=true;
 try{
  const entry=await deviceKey('read');
  if(validDeviceKey(entry))showSaved(true);
  else if(entry)await deviceKey('forget');
 }catch{storageUnavailable()}
 finally{$('enter').disabled=false}
}
checkDevice();
$('unlock').onsubmit=async e=>{
 e.preventDefault();
 if($('enter').disabled||$('forget').disabled)return;
 const saved=usingSaved,remember=$('remember').checked;
 $('error').textContent='';
 $('enter').disabled=$('forget').disabled=$('remember').disabled=true;
 $('enter').firstChild.textContent='開啟中… ';
 let warn=false;
 try{
  let k,entry;
  if(saved){
   try{entry=await deviceKey('read')}catch{showSaved(false);storageUnavailable();throw new Error('missing')}
   if(!validDeviceKey(entry)){await forgetSaved();throw new Error('missing')}
   k=entry.key;
  }
  const b=await load('index');
  if(!saved)k=await openKey($('pass').value.toUpperCase().replace(/[-\s]/g,''),b.slice(0,16));
  const decoded=JSON.parse(new TextDecoder().decode(await decrypt(k,b.slice(16))));
  for(const r of decoded)r.search=norm([r.name,r.org,r.phone,r.notes,names[r.cat],dateTerms(r.collected),versionTerms(r.earliest)].join('|'));
  if(remember&&!saved){
   try{await deviceKey('save',{key:k,expires:Date.now()+rememberPeriod})}
   catch{warn=true}
  }
  key=k;records=decoded;
  $('pass').value='';$('gate').hidden=true;$('book').hidden=false;
  $('storageWarning').hidden=!warn;
  $('exit').title=(saved||remember)&&!warn?'鎖定並清除此瀏覽器記住的密碼':'鎖定';
  render();window.scrollTo(0,0);
 }catch(err){
  const invalid=err.name==='OperationError'||err.name==='DataError';
  if(saved&&invalid)await forgetSaved();
  if(!$('error').textContent)$('error').textContent=saved&&(invalid||err.message==='missing')?'記住的密碼已失效，請重新輸入。':
   invalid?'分享密碼不正確，請再試一次。':'無法開啟名片簿，請檢查網路後重試。';
  if(!usingSaved)$('pass').focus()
 }finally{
  $('enter').disabled=$('forget').disabled=false;$('enter').firstChild.textContent='開啟名片簿 ';
  $('remember').disabled=$('hint').dataset.unavailable==='yes';
 }
};
$('exit').onclick=async()=>{
 key=null;records=[];visible=[];cache.clear();freePhoto();current=null;
 $('list').replaceChildren();$('q').value='';$('book').hidden=true;
 $('gate').hidden=false;showSaved(false);$('enter').disabled=true;
 $('pass').value='';$('pass').type='password';$('eye').setAttribute('aria-label','顯示密碼');$('eye').setAttribute('aria-pressed','false');
 $('person').textContent=$('org').textContent=$('phone').textContent=$('notes').textContent='';
 try{await deviceKey('forget');location.reload()}
 catch{$('error').textContent=cannotForget;$('enter').disabled=false}
};

function render(){
 const terms=$('q').value.trim().split(/\s+/).map(norm).filter(Boolean);
 const found=records.filter(r=>terms.every(t=>r.search.includes(t)));
 const counts=names.map((_,i)=>i===5?found.length:found.filter(r=>r.cat===i).length);
 if(!nav.children.length)for(const i of [5,0,1,2,3,4]){
  const b=btn('',()=>{cat=i;page=1;render();b.scrollIntoView({block:'nearest',inline:'nearest'})});
  b.dataset.cat=i;b.append(icon(i),names[i],node('b'));nav.append(b)
 }
 for(const b of nav.children){let i=+b.dataset.cat;b.setAttribute('aria-pressed',String(i===cat));b.lastChild.textContent=fmt(counts[i])}
 visible=found.filter(r=>cat===5||r.cat===cat);
 const sort=$('sort').value;
 if(sort==='old')visible.reverse();
 if(sort==='name'||sort==='org'){const cmp=new Intl.Collator('zh-Hant-TW',{numeric:true}).compare;visible.sort((a,b)=>cmp(a[sort]||'龘',b[sort]||'龘'))}
 document.querySelector('.title h2').textContent=names[cat];$('total').textContent=fmt(visible.length);
 $('clear').hidden=!$('q').value;
 showPage()
}

function dateLabel(date){
 if(!date)return '未記錄';
 const [y,m,d]=date.split('-');
 return y+'年'+m+'月'+d+'日';
}
function displayDate(date){
 const wrap=node('span','collection-date');
 const value=node(date?'time':'span',date?'':'undated',dateLabel(date));
 if(date)value.dateTime=date;
 wrap.append(node('span','','收錄日期'),value);
 return wrap;
}
function recordedDetails(r){
 const block=document.createDocumentFragment();
 block.append(displayDate(r.collected));
 if(r.earliest){
  const earlier=node('span','collection-date version-date');
  earlier.append(node('span','','日期依據'),node('span','','最早查到的版本'));
  earlier.title='依名片最早出現的檔案日期補填，實際收錄時間可能更早。';
  block.append(earlier);
 }
 return block;
}
function phoneAndDate(r){
 const box=node('div','contact-summary');
 box.append(node('div','number',r.phone.split('\n')[0]||'—'),displayDate(r.collected));
 return box;
}
function versionTerms(date){
 return date?dateTerms(date).replace('收錄日期','最早查到的版本'):'';
}
function dateTerms(date){
 if(!date)return '收錄日期未記錄';
 const [y,m,d]=date.split('-');
 return ['收錄日期'+dateLabel(date),date,date.replaceAll('-','/'),y+'/'+Number(m)+'/'+Number(d),y+'年'+Number(m)+'月'+Number(d)+'日'].join('|');
}

function showPage(){
 const from=(page-1)*perPage,to=Math.min(from+perPage,visible.length),last=Math.ceil(visible.length/perPage);
 $('result').textContent=visible.length?'顯示 '+fmt(from+1)+'–'+fmt(to)+' 筆，共 '+fmt(visible.length)+' 筆':'沒有符合的名片';
 $('list').replaceChildren();$('pages').replaceChildren();
 if(!visible.length){const e=node('div','empty','請更換關鍵字或選擇其他分類。');let b=btn('查看全部名片',()=>{$('q').value='';cat=5;page=1;render();nav.scrollLeft=0});e.append(b);$('list').append(e);return}
 for(const r of visible.slice(from,to)){
 const b=btn('',()=>openCard(r)),title=r.name||r.org.split('\n')[0]||'未列姓名';
 b.className='row';let parts=r.org.split('\n'),co=node('div','company');co.append(node('span','',r.name?parts.shift()||'未列單位':''),node('em','',parts.join(' ')));
 b.append(node('span','avatar c'+r.cat,Array.from(title)[0].toUpperCase()),node('b','name',title),co,phoneAndDate(r),node('span','tag c'+r.cat,names[r.cat]),icon('next'));$('list').append(b)
 }
 if(last<2)return;
 function pager(i,t){let b=btn(t?'':i,()=>{page=i;showPage();window.scrollTo(0,0)});if(t){b.append(icon(t));b.setAttribute('aria-label',t==='prev'?'上一頁':'下一頁')}else if(i===page)b.setAttribute('aria-current','page');b.disabled=i<1||i>last;$('pages').append(b)}
 pager(page-1,'prev');let start=Math.min(Math.max(1,page-2),Math.max(last-4,1));for(let i=start;i<=Math.min(start+4,last);i++)pager(i);pager(page+1,'next')
}
$('sort').onchange=$('q').oninput=()=>{page=1;render()};
$('clear').onclick=()=>{$('q').value='';page=1;render();$('q').focus()};
document.addEventListener('keydown',e=>{if(e.key==='/'&&!$('book').hidden&&!document.querySelector('dialog[open]')&&document.activeElement!==$('q')){e.preventDefault();$('q').focus()}});
function freePhoto(){generation++;if(photoUrl)URL.revokeObjectURL(photoUrl);photoUrl=null;$('photo').removeAttribute('src');$('full').removeAttribute('src')}
async function face(i){
 freePhoto();const id=generation;
 const [n,off,len]=current.images[i];
 for(let j=0;j<$('faces').children.length;j++)$('faces').children[j].setAttribute('aria-pressed',String(i===j));
 $('loading').textContent='名片載入中…';$('photo').hidden=true;
 try{
 if(!cache.has(n)){if(cache.size>=6)cache.delete(cache.keys().next().value);cache.set(n,load('p'+n).then(b=>decrypt(key,b)))}
 const bytes=await cache.get(n);if(generation!==id)return;
 photoUrl=URL.createObjectURL(new Blob([bytes.slice(off,off+len)],{type:'image/webp'}));$('photo').src=photoUrl;
 $('photo').alt=(current.name||'')+' '+['正面','背面','附圖'][i];$('photo').hidden=false;$('loading').textContent=''
 }catch(e){cache.delete(n);if(generation===id)$('loading').textContent='載入失敗，點此重試'}
}
$('zoom').onclick=()=>{if(!photoUrl){face([...$('faces').children].findIndex(b=>b.getAttribute('aria-pressed')==='true'));return}$('full').src=photoUrl;$('large').showModal()};
$('full').onclick=()=>$('large').close();
for(const d of document.querySelectorAll('dialog')){d.querySelector('.close').onclick=()=>d.close();d.onclick=e=>{if(e.target===d&&e.clientX!==0){const r=d.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)d.close()}}}
$('detail').onclose=()=>{freePhoto();current=null};
const pattern=/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|\+?886[- ]?\d[- \d]{7,14}|\(?0\d{1,3}\)?[- ]?\d{2,4}[- ]?\d{3,4}(?:#\d+)?/ig;
function contact(el,str){
 el.replaceChildren();let pos=0;
 for(const m of str.matchAll(pattern)){
 el.append(str.slice(pos,m.index));const a=node('a','',m[0]);a.href=m[0].includes('@')?'mailto:'+m[0]:'tel:'+m[0].replace(/[^\d+#]/g,'').replace('#',';ext=');el.append(a);pos=m.index+m[0].length
 }el.append(str.slice(pos))
}
function openCard(r){
 current=r;$('person').textContent=r.name||'未列姓名';$('org').textContent=r.org;$('recorded').replaceChildren(recordedDetails(r));
 $('tag').className='tag c'+r.cat;$('tag').textContent=names[r.cat];
 $('telbox').hidden=!r.phone;$('notebox').hidden=!r.notes;contact($('phone'),r.phone);contact($('notes'),r.notes);
 $('photos').hidden=!r.images.length;$('faces').replaceChildren();$('faces').hidden=r.images.length<2;
 r.images.forEach((v,i)=>$('faces').append(btn(['正面','背面','附圖'][i]||'附圖 '+i,()=>face(i))));
 if(r.images.length)face(0);$('detail').showModal();$('detail').scrollTop=0
}
function notice(msg){clearTimeout(notifyTimer);$('detail').append($('toast'));$('toast').hidden=false;$('toast').textContent=msg;notifyTimer=setTimeout(()=>$('toast').hidden=true,2000)}
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText([current.name,current.org,current.phone,current.notes].filter(Boolean).join('\n'));notice('已複製聯絡資料')}catch{notice('請選取文字後手動複製')}};
$('vcf').onclick=()=>{
 const r=current,esc=t=>t.replace(/([\\,;])/g,'\\$1').replace(/\n/g,'\\n');
 const name=esc(r.name||r.org||'聯絡人');
 let lines=['BEGIN:VCARD','VERSION:3.0','FN:'+name,'N:'+name+';;;;','ORG:'+esc(r.org.split('\n')[0])];
 for(const [v] of (r.phone+'\n'+r.notes).matchAll(pattern))if(v.includes('@'))lines.push('EMAIL:'+v);
 for(const [v] of r.phone.matchAll(pattern))if(!v.includes('@'))lines.push('TEL;TYPE='+(/^09/.test(v)?'CELL':'WORK')+':'+v);
 lines.push('NOTE:'+esc([r.org,r.phone,r.notes].filter(Boolean).join('\n')),'END:VCARD','');
 const a=node('a');a.href=URL.createObjectURL(new Blob([lines.join('\r\n')],{type:'text/vcard;charset=utf-8'}));a.download=(r.name||'名片')+'.vcf';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
};

