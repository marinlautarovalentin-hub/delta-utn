/* Delta · Seguridad y privacidad de la versión web
   ---------------------------------------------------------------------------
   - No hay servidor ni cuentas: todo queda en el navegador de cada dispositivo.
   - Bloqueo opcional con contraseña. Con la protección activa, los datos
     personales se guardan cifrados:
       · localStorage (materias, notas, fechas, gimnasio): XSalsa20-Poly1305 (tweetnacl).
       · IndexedDB (archivos, apuntes, versiones, puntos de restauración, fotos y
         música): AES-256-GCM (Web Crypto).
     La clave de datos es aleatoria y se guarda envuelta con una clave derivada de
     la contraseña (PBKDF2-SHA256, 600.000 iteraciones). La contraseña no se guarda.
   - La app (js/app.js) recién arranca cuando el dispositivo está desbloqueado.
   - Bloqueo automático por inactividad, «Bloquear ahora» (Alt+L) y borrado
     completo de los datos de este dispositivo.
   - Además: protección contra clickjacking y registro del modo sin conexión. */
(function(){
'use strict';

/* ---------- Anti-clickjacking: Delta no se deja mostrar dentro de otro sitio ---------- */
if(window.top!==window.self){
  let mismo=false;try{mismo=window.top.location.origin===location.origin;}catch(e){}
  if(!mismo){
    document.documentElement.innerHTML='<body style="font:16px system-ui;padding:24px;background:#0D1222;color:#fff"><p>Por seguridad, Delta no se puede abrir dentro de otra página.</p><p><a style="color:#F2B84B" target="_top" rel="noopener noreferrer"></a></p></body>';
    const a=document.querySelector('a');if(a){a.href=location.href;a.textContent='Abrir Delta en su propia pestaña';}
    window.DeltaSeg={arrancar(){},idbActivo(){return false;}};
    return;
  }
}

const META_KEY='delta-seg',BORRAR_KEY='delta-borrar-pendiente';
const LS_PROT=k=>k==='mi-carrera-utn-v1'||k==='delta-gimnasio'||k.indexOf('mcu-nota-')===0;
const IDB_DB='mi-utn-archivos',IDB_VER=5,IDB_STORES=['blobs','snaps','fondos','musica','notas','notasVer'],IDB_PROT=new Set(IDB_STORES);
const PREF='dsg1:',ITER=600000,MIN_PASS=8;
const AUTO_OPS=[[1,'1 minuto'],[5,'5 minutos'],[15,'15 minutos'],[30,'30 minutos'],[60,'1 hora'],[0,'Nunca']];
const te=new TextEncoder(),td=new TextDecoder();
const nacl=window.nacl;
const hayCripto=!!(window.crypto&&crypto.subtle&&window.isSecureContext&&nacl&&nacl.secretbox);

let realLS=null;try{realLS=window.localStorage;}catch(e){}
const SP=window.Storage&&Storage.prototype;
const oGet=SP&&SP.getItem,oSet=SP&&SP.setItem,oDel=SP&&SP.removeItem,oClear=SP&&SP.clear;
const rGet=k=>{try{return realLS?oGet.call(realLS,k):null;}catch(e){return null;}};
const rSet=(k,v)=>oSet.call(realLS,k,v);
const rDel=k=>{try{oDel.call(realLS,k);}catch(e){}};

let K=null;            /* claves en memoria mientras está desbloqueado: {ls:Uint8Array, idb:CryptoKey} */
let cifrarEscrituras=true; /* false mientras se quita la protección: se sigue leyendo lo cifrado, pero se escribe sin cifrar */
const cache=new Map(); /* valores descifrados de las claves protegidas de localStorage */
let iniciarApp=null,appIniciada=false;

/* ---------- Utilidades ---------- */
const $q=(s,r)=>(r||document).querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const dormir=ms=>new Promise(r=>setTimeout(r,ms));
function b64e(u){let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s);}
function b64d(s){const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
const azar=n=>crypto.getRandomValues(new Uint8Array(n));
function leerMeta(){try{const m=JSON.parse(rGet(META_KEY)||'null');return m&&m.v===1&&m.kdf&&m.w?m:null;}catch(e){return null;}}
function guardarMeta(m){rSet(META_KEY,JSON.stringify(m));}

/* ---------- Claves ---------- */
async function derivarKek(pass,salt,it){
  const base=await crypto.subtle.importKey('raw',te.encode(String(pass).normalize('NFC')),'PBKDF2',false,['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},base,256));
}
async function subclaves(dek){
  const hk=await crypto.subtle.importKey('raw',dek,'HKDF',false,['deriveBits','deriveKey']),salt=new Uint8Array(32);
  const ls=new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info:te.encode('delta-ls-v1')},hk,256));
  const idb=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:te.encode('delta-idb-v1')},hk,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  return {ls,idb};
}
/* Abre la clave de datos con la contraseña. Devuelve {dek} o null si la contraseña no corresponde. */
async function abrirDek(meta,pass){
  const kek=await derivarKek(pass,b64d(meta.kdf.s),meta.kdf.it);
  const dek=nacl.secretbox.open(b64d(meta.w.c),b64d(meta.w.n),kek);
  kek.fill(0);
  return dek||null;
}
async function envolverDek(dek,pass,base){
  const salt=azar(16),kek=await derivarKek(pass,salt,ITER),n=azar(24);
  const c=nacl.secretbox(dek,n,kek);kek.fill(0);
  return Object.assign({},base||{},{v:1,kdf:{a:'PBKDF2-SHA256',it:ITER,s:b64e(salt)},w:{a:'XSalsa20-Poly1305',n:b64e(n),c:b64e(c)}});
}

/* ---------- localStorage cifrado (síncrono, para no perder lo último que se guarda al cerrar) ---------- */
function encLS(str){
  const n=nacl.randomBytes(24),c=nacl.secretbox(te.encode(str),n,K.ls),u=new Uint8Array(24+c.length);
  u.set(n);u.set(c,24);return PREF+b64e(u);
}
function decLS(v){
  if(typeof v!=='string'||v.indexOf(PREF)!==0)return v;
  const u=b64d(v.slice(PREF.length)),m=nacl.secretbox.open(u.subarray(24),u.subarray(0,24),K.ls);
  if(!m)throw new Error('No se pudo descifrar');
  return td.decode(m);
}
if(SP&&realLS){
  SP.getItem=function(k){if(K&&this===realLS){k=String(k);if(LS_PROT(k))return cache.has(k)?cache.get(k):null;}return oGet.call(this,k);};
  SP.setItem=function(k,v){if(K&&this===realLS){k=String(k);if(LS_PROT(k)){v=String(v);oSet.call(this,k,cifrarEscrituras?encLS(v):v);cache.set(k,v);return;}}return oSet.call(this,k,v);};
  SP.removeItem=function(k){if(this===realLS)cache.delete(String(k));return oDel.call(this,k);};
  SP.clear=function(){if(this===realLS)cache.clear();return oClear.call(this);};
}
/* Otra ventana de Delta guardó algo: se descifra antes de que lo vea la app */
window.addEventListener('storage',e=>{
  if(!e.isTrusted)return;
  if(e.key===null){location.reload();return;}
  if(e.key===META_KEY){if(!!e.oldValue!==!!e.newValue)location.reload();return;}
  if(!K||!e.key||!LS_PROT(e.key))return;
  e.stopImmediatePropagation();
  let nv=null,ov=null;
  try{nv=e.newValue==null?null:decLS(e.newValue);}catch(x){return;}
  try{ov=e.oldValue==null?null:decLS(e.oldValue);}catch(x){}
  if(nv==null)cache.delete(e.key);else cache.set(e.key,nv);
  window.dispatchEvent(new StorageEvent('storage',{key:e.key,oldValue:ov,newValue:nv,url:e.url}));
},true);

/* ---------- IndexedDB cifrado (archivos, apuntes, copias internas, fotos, música) ---------- */
function esJson(v,prof){
  if(v===null)return true;
  const t=typeof v;
  if(t==='string'||t==='boolean')return true;
  if(t==='number')return isFinite(v);
  if(t!=='object'||(prof|0)>60)return false;
  if(Array.isArray(v))return v.every(x=>x===undefined||esJson(x,(prof|0)+1));
  const pr=Object.getPrototypeOf(v);if(pr!==Object.prototype&&pr!==null)return false;
  return Object.keys(v).every(k=>v[k]===undefined||esJson(v[k],(prof|0)+1));
}
async function encVal(v){
  if(v==null||(v&&v.__dsg===1)||!cifrarEscrituras)return v;
  const iv=azar(12);
  if(v instanceof Blob){
    const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},K.idb,await v.arrayBuffer());
    const f=(typeof File!=='undefined')&&v instanceof File;
    return {__dsg:1,t:'b',ty:v.type||'',nm:f?v.name:null,lm:f?v.lastModified:0,iv,ct};
  }
  if(!esJson(v))return v; /* algo que no se puede pasar a texto: queda como está */
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},K.idb,te.encode(JSON.stringify(v)));
  return {__dsg:1,t:'j',iv,ct};
}
async function decVal(v){
  if(!v||v.__dsg!==1)return v;
  if(!K)throw new Error('Delta está bloqueada');
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:v.iv},K.idb,v.ct);
  if(v.t==='b')return v.nm!=null&&typeof File!=='undefined'?new File([pt],v.nm,{type:v.ty,lastModified:v.lm||0}):new Blob([pt],{type:v.ty});
  return JSON.parse(td.decode(pt));
}
/* Envuelve LocalFiles.tx de la app: anota las operaciones, cifra lo que se escribe,
   las ejecuta en una sola transacción y descifra lo que se lee. */
async function idbTx(crudo,store,mode,fn){
  const ops=[],rq=i=>({__op:i});
  const rec={
    put(v,k){ops.push({m:'put',a:[v,k]});return rq(ops.length-1);},
    add(v,k){ops.push({m:'add',a:[v,k]});return rq(ops.length-1);},
    get(k){ops.push({m:'get',a:[k]});return rq(ops.length-1);},
    getAll(q,c){ops.push({m:'getAll',a:[q,c].filter(x=>x!==undefined)});return rq(ops.length-1);},
    getAllKeys(q,c){ops.push({m:'getAllKeys',a:[q,c].filter(x=>x!==undefined)});return rq(ops.length-1);},
    count(q){ops.push({m:'count',a:q===undefined?[]:[q]});return rq(ops.length-1);},
    delete(k){ops.push({m:'delete',a:[k]});return rq(ops.length-1);},
    clear(){ops.push({m:'clear',a:[]});return rq(ops.length-1);}
  };
  const q=fn(rec);
  for(const o of ops)if(o.m==='put'||o.m==='add')o.a[0]=await encVal(o.a[0]);
  const res=await crudo(store,mode,st=>{let r=null;ops.forEach((o,i)=>{const x=st[o.m](...o.a);if(q&&q.__op===i)r=x;});return r;});
  if(!q||q.__op==null)return res;
  const m=ops[q.__op].m;
  if(m==='get')return decSeguro(res);
  if(m==='getAll')return Promise.all((res||[]).map(decSeguro));
  return res;
}
async function decSeguro(v){try{return await decVal(v);}catch(e){console.error('Delta: no se pudo descifrar un registro',e);return null;}}

/* Acceso directo a la base de la app (para cifrar o descifrar lo que ya estaba guardado) */
function abrirIdb(){
  return new Promise((res,rej)=>{
    if(!window.indexedDB){res(null);return;}
    let r;try{r=indexedDB.open(IDB_DB,IDB_VER);}catch(e){res(null);return;}
    r.onupgradeneeded=()=>{const db=r.result;IDB_STORES.forEach(n=>{if(!db.objectStoreNames.contains(n))db.createObjectStore(n);});};
    r.onsuccess=()=>{const db=r.result;db.onversionchange=()=>db.close();res(db);};
    r.onerror=()=>{const e=r.error;if(e&&e.name==='VersionError'){const r2=indexedDB.open(IDB_DB);r2.onsuccess=()=>res(r2.result);r2.onerror=()=>rej(r2.error);}else rej(e);};
  });
}
function req(db,store,mode,f){return new Promise((res,rej)=>{const t=db.transaction(store,mode),q=f(t.objectStore(store));let out;if(q)q.onsuccess=()=>{out=q.result;};t.oncomplete=()=>res(out);t.onerror=()=>rej(t.error);t.onabort=()=>rej(t.error);});}
const huella=v=>{if(v==null)return 'n';if(v.__dsg===1)return 'e'+b64e(v.iv);if(v instanceof Blob)return 'b'+v.size+'|'+v.type;try{return 'j'+JSON.stringify(v);}catch(e){return 'x';}};
async function migrarIdb(cifrar,avance){
  const db=await abrirIdb();if(!db)return;
  try{
    const tareas=[];
    for(const s of IDB_STORES){if(!db.objectStoreNames.contains(s))continue;const ks=await req(db,s,'readonly',st=>st.getAllKeys());(ks||[]).forEach(k=>tareas.push([s,k]));}
    let i=0;
    for(const [s,k] of tareas){
      i++;if(avance)avance(i,tareas.length);
      const v=await req(db,s,'readonly',st=>st.get(k));
      if(v==null||(cifrar?v.__dsg===1:v.__dsg!==1))continue;
      const nuevo=cifrar?await encVal(v):await decVal(v);
      if(nuevo===v)continue;
      const h=huella(v);
      await req(db,s,'readwrite',st=>{const g=st.get(k);g.onsuccess=()=>{if(huella(g.result)===h)st.put(nuevo,k);};return null;});
    }
  }finally{db.close();}
}
function migrarLS(cifrar){
  if(!realLS)return;
  const ks=[];for(let i=0;i<realLS.length;i++){const k=realLS.key(i);if(k&&LS_PROT(k))ks.push(k);}
  ks.forEach(k=>{
    const v=rGet(k);if(v==null)return;
    if(cifrar){if(v.indexOf(PREF)!==0){rSet(k,encLS(v));cache.set(k,v);}}
    else if(v.indexOf(PREF)===0){const p=decLS(v);rSet(k,p);cache.set(k,p);}
  });
}
/* Carga en memoria las claves protegidas ya descifradas. Si alguna no se puede descifrar, no se inicia la app. */
function cargarCache(){
  cache.clear();if(!realLS)return;
  for(let i=0;i<realLS.length;i++){const k=realLS.key(i);if(k&&LS_PROT(k)){const v=rGet(k);if(v!=null)cache.set(k,decLS(v));}}
}

/* ---------- Arranque ---------- */
function ejecutarApp(){
  if(appIniciada||!iniciarApp)return;appIniciada=true;
  iniciarApp();
  setTimeout(()=>{try{if(navigator.storage&&navigator.storage.persist)navigator.storage.persisted().then(p=>{if(!p)navigator.storage.persist();}).catch(()=>{});}catch(e){}},4000);
}
async function borradoPendiente(){
  if(rGet(BORRAR_KEY)!=='1')return false;
  await borrarTodo(true);return true;
}
const DeltaSeg={
  alGuardar:null,
  arrancar(fn){
    iniciarApp=fn;
    if(rGet(BORRAR_KEY)==='1'){borradoPendiente();return;}
    const meta=leerMeta();
    if(!meta){ejecutarApp();return;}
    mostrarBloqueo(meta);
  },
  idbActivo:store=>!!K&&IDB_PROT.has(store),
  idbTx,
  activo:()=>!!leerMeta(),
  bloquear
};
window.DeltaSeg=DeltaSeg;

/* ---------- Pantalla de bloqueo ---------- */
let fallos=0,esperaHasta=0;
function logoSrc(){const im=$q('.brand .logo');return im?im.getAttribute('src'):'icons/icon-192.png';}
function mostrarBloqueo(meta){
  document.documentElement.classList.add('seg-bloqueado');
  const el=document.createElement('div');el.id='seg-lock';el.setAttribute('role','dialog');el.setAttribute('aria-modal','true');el.setAttribute('aria-labelledby','seg-lock-t');
  el.innerHTML=`<div class="seg-card">
    <img class="seg-logo" alt="" width="72" height="72">
    <h1 id="seg-lock-t">Delta está bloqueada</h1>
    <p class="seg-sub">Escribí tu contraseña para ver tus datos de este dispositivo.</p>
    <form class="seg-form" autocomplete="on" novalidate>
      <label class="seg-l" for="seg-pass">Contraseña</label>
      <div class="seg-fila"><input id="seg-pass" class="inp" type="password" autocomplete="current-password" required minlength="1" spellcheck="false" enterkeyhint="go">
      <button type="button" class="seg-ver" aria-pressed="false" aria-label="Mostrar contraseña" title="Mostrar contraseña">Ver</button></div>
      <button type="submit" class="btn seg-entrar">Desbloquear</button>
      <p class="seg-err" role="alert" aria-live="assertive"></p>
    </form>
    <button type="button" class="link seg-olv-b">Olvidé la contraseña</button>
    <div class="seg-olv" hidden>
      <p>La contraseña no se guarda en ningún lado y tus datos están cifrados con ella: <b>no hay forma de recuperarlos sin la contraseña</b>. Si tenés una copia de seguridad, podés borrar todo y restaurarla después desde Ajustes.</p>
      <label class="seg-l" for="seg-borrar">Para borrar todos los datos de Delta en este dispositivo, escribí <b>BORRAR</b></label>
      <div class="seg-fila"><input id="seg-borrar" class="inp" autocomplete="off" spellcheck="false"><button type="button" class="btn danger sm seg-borrar-b" disabled>Borrar todo</button></div>
    </div>
    <p class="seg-pie">Tus datos se guardan solo en este dispositivo, cifrados.</p>
  </div>`;
  document.body.appendChild(el);
  $q('.seg-logo',el).src=logoSrc();
  const f=$q('.seg-form',el),inp=$q('#seg-pass',el),btn=$q('.seg-entrar',el),err=$q('.seg-err',el);
  $q('.seg-ver',el).addEventListener('click',e=>{const on=inp.type==='password';inp.type=on?'text':'password';e.currentTarget.setAttribute('aria-pressed',String(on));e.currentTarget.textContent=on?'Ocultar':'Ver';inp.focus();});
  $q('.seg-olv-b',el).addEventListener('click',()=>{const o=$q('.seg-olv',el);o.hidden=!o.hidden;if(!o.hidden)$q('#seg-borrar',el).focus();});
  const bi=$q('#seg-borrar',el),bb=$q('.seg-borrar-b',el);
  bi.addEventListener('input',()=>{bb.disabled=bi.value.trim().toUpperCase()!=='BORRAR';});
  bb.addEventListener('click',()=>{if(bi.value.trim().toUpperCase()==='BORRAR'){bb.disabled=true;bb.textContent='Borrando…';borrarTodo();}});
  f.addEventListener('submit',async e=>{
    e.preventDefault();
    const pass=inp.value;if(!pass){err.textContent='Escribí tu contraseña.';inp.focus();return;}
    const w=esperaHasta-Date.now();if(w>0){err.textContent='Demasiados intentos. Esperá '+Math.ceil(w/1000)+' s.';return;}
    btn.disabled=true;btn.textContent='Verificando…';err.textContent='';
    try{
      const m=leerMeta();
      if(!m){location.reload();return;}
      const dek=await abrirDek(m,pass);
      if(!dek){
        fallos++;if(fallos>=3)esperaHasta=Date.now()+Math.min(60000,2000*Math.pow(2,fallos-3));
        err.textContent='Contraseña incorrecta.';btn.disabled=false;btn.textContent='Desbloquear';inp.select();return;
      }
      K=await subclaves(dek);dek.fill(0);cifrarEscrituras=m.estado!=='desactivando';
      try{cargarCache();}
      catch(x){K=null;cache.clear();err.textContent='La contraseña es correcta, pero algunos datos están dañados y no se pudieron descifrar. Para no perder nada, Delta no se abre. Si tenés una copia de seguridad, podés borrar todo y restaurarla.';btn.textContent='Desbloquear';btn.disabled=false;return;}
      inp.value='';
      el.remove();document.documentElement.classList.remove('seg-bloqueado');
      ejecutarApp();
      iniciarAutobloqueo();
      continuarMigracion(m);
    }catch(x){console.error(x);err.textContent='No se pudo verificar la contraseña en este navegador.';btn.disabled=false;btn.textContent='Desbloquear';}
  });
  setTimeout(()=>inp.focus(),50);
}
/* Si una activación o desactivación quedó a mitad de camino (por ejemplo, se cerró la pestaña), se termina ahora */
async function continuarMigracion(m){
  try{
    if(m.estado==='desactivando'){await quitarCifrado();return;}
    if(m.mig!=='ok'){migrarLS(true);await migrarIdb(true);const mm=leerMeta();if(mm){mm.mig='ok';guardarMeta(mm);}}
  }catch(e){console.error('Delta: migración pendiente',e);}
}

/* ---------- Bloqueo automático y manual ---------- */
let ultimaAct=Date.now(),ocultoDesde=0,tAuto=0;
function minutosAuto(){const m=leerMeta();return m?(Number.isFinite(m.auto)?m.auto:5):0;}
function pomodoroCorriendo(){try{const p=JSON.parse(rGet('mi-utn-pomo-run')||'null');return !!(p&&p.running&&!p.done);}catch(e){return false;}}
function iniciarAutobloqueo(){
  if(tAuto)return;
  const act=()=>{ultimaAct=Date.now();};
  ['pointerdown','keydown','wheel','touchstart','input'].forEach(ev=>document.addEventListener(ev,act,{capture:true,passive:true}));
  let mm=0;document.addEventListener('pointermove',()=>{const t=Date.now();if(t-mm>5000){mm=t;ultimaAct=t;}},{capture:true,passive:true});
  document.addEventListener('visibilitychange',()=>{
    if(document.hidden)ocultoDesde=Date.now();
    else{const min=minutosAuto();if(K&&min>0&&ocultoDesde&&Date.now()-ocultoDesde>min*60000&&!pomodoroCorriendo())bloquear();ocultoDesde=0;}
  });
  tAuto=setInterval(()=>{const min=minutosAuto();if(K&&min>0&&Date.now()-ultimaAct>min*60000&&!pomodoroCorriendo())bloquear();},15000);
}
let bloqueando=false;
async function bloquear(){
  if(bloqueando||!leerMeta())return;bloqueando=true;
  try{if(DeltaSeg.alGuardar)DeltaSeg.alGuardar();}catch(e){}
  document.documentElement.classList.add('seg-saliendo');
  await dormir(450); /* deja terminar las escrituras pendientes en IndexedDB */
  K=null;cache.clear();
  location.reload();
}
document.addEventListener('keydown',e=>{if(e.altKey&&!e.ctrlKey&&!e.metaKey&&(e.key==='l'||e.key==='L')&&K){e.preventDefault();bloquear();}});

/* ---------- Activar, cambiar y quitar la protección ---------- */
async function activar(pass,auto,avance){
  const dek=azar(32);
  const meta=await envolverDek(dek,pass,{estado:'activo',auto,mig:'',t:Date.now()});
  const claves=await subclaves(dek);dek.fill(0);
  try{if(DeltaSeg.alGuardar)DeltaSeg.alGuardar();}catch(e){}
  await dormir(500);
  /* A partir de acá la app lee de la memoria y todo lo que escribe se guarda cifrado */
  cache.clear();if(realLS)for(let i=0;i<realLS.length;i++){const k=realLS.key(i);if(k&&LS_PROT(k)){const v=rGet(k);if(v!=null)cache.set(k,v);}}
  cifrarEscrituras=true;K=claves;
  guardarMeta(meta);
  migrarLS(true);
  await migrarIdb(true,avance);
  const m=leerMeta();if(m){m.mig='ok';guardarMeta(m);}
  iniciarAutobloqueo();
}
async function cambiarPass(actual,nueva){
  const m=leerMeta();if(!m)throw new Error('sin-proteccion');
  const dek=await abrirDek(m,actual);if(!dek)return false;
  const nm=await envolverDek(dek,nueva,{estado:m.estado,auto:m.auto,mig:m.mig,t:m.t});dek.fill(0);
  guardarMeta(nm);return true;
}
async function quitarCifrado(avance){
  const m=leerMeta();if(!m)return;
  if(m.estado!=='desactivando'){m.estado='desactivando';guardarMeta(m);}
  cifrarEscrituras=false; /* desde acá todo lo nuevo se escribe sin cifrar */
  try{if(DeltaSeg.alGuardar)DeltaSeg.alGuardar();}catch(e){}
  await dormir(400);
  migrarLS(false);
  await migrarIdb(false,avance);
  await migrarIdb(false); /* segunda pasada: lo que se haya escrito durante la primera */
  migrarLS(false);rDel(META_KEY); /* sin esperas entre estas líneas: ninguna escritura queda en el medio */
  K=null;cache.clear();cifrarEscrituras=true;
}
async function verificar(pass){const m=leerMeta();if(!m)return false;const d=await abrirDek(m,pass);if(d){d.fill(0);return true;}return false;}

/* ---------- Borrar todo lo de Delta en este dispositivo ---------- */
async function borrarTodo(continuacion){
  try{rSet(BORRAR_KEY,'1');}catch(e){}
  K=null;cache.clear();
  const nombres=new Set([IDB_DB,'mi-utn-geogebra']);
  try{if(indexedDB.databases)(await indexedDB.databases()).forEach(d=>{if(d&&d.name)nombres.add(d.name);});}catch(e){}
  const bloqueadas=[];
  await Promise.all([...nombres].map(n=>new Promise(res=>{
    let r;try{r=indexedDB.deleteDatabase(n);}catch(e){res();return;}
    let listo=false;const fin=()=>{if(!listo){listo=true;res();}};
    r.onsuccess=fin;r.onerror=fin;r.onblocked=()=>{bloqueadas.push(n);setTimeout(fin,1500);};
  })));
  try{if(window.caches){const ks=await caches.keys();await Promise.all(ks.map(k=>caches.delete(k)));}}catch(e){}
  try{if(navigator.serviceWorker){const rs=await navigator.serviceWorker.getRegistrations();await Promise.all(rs.map(r=>r.unregister()));}}catch(e){}
  try{sessionStorage.clear();}catch(e){}
  try{oClear.call(realLS);}catch(e){}
  /* Si alguna base seguía abierta en otra pestaña, se vuelve a intentar al abrir Delta */
  if(bloqueadas.length&&!continuacion){try{rSet(BORRAR_KEY,'1');}catch(e){}}
  location.reload();
}

/* ---------- Sección «Seguridad y privacidad» en Ajustes ---------- */
const autoSel=(id,val)=>`<select class="inp" id="${id}">${AUTO_OPS.map(([v,l])=>`<option value="${v}"${v===val?' selected':''}>${l}</option>`).join('')}</select>`;
const passFld=(id,label,ac)=>`<label class="field seg-pf"><span>${label}</span><input class="inp" id="${id}" type="password" autocomplete="${ac}" spellcheck="false" maxlength="200"></label>`;
function pintarAjustes(box){
  const m=leerMeta(),on=!!m;
  const det=`<details class="mas seg-det"><summary>Cómo se cuidan tus datos</summary><ul class="hint-l">
      <li><b>Sin servidor ni cuentas.</b> Delta es un sitio estático: tus materias, notas, apuntes y archivos se guardan solo en este navegador y nunca se envían a internet. Cada dispositivo tiene sus propios datos.</li>
      <li><b>Conexión cifrada (HTTPS) y política de seguridad estricta.</b> La página no puede cargar código de otros sitios ni mandar datos afuera. GeoGebra corre aislado en un marco aparte y sin ejecutar scripts que vengan dentro de archivos .ggb.</li>
      <li><b>Con contraseña:</b> los datos quedan cifrados con AES-256-GCM y XSalsa20-Poly1305. La clave sale de tu contraseña con PBKDF2-SHA256 (600.000 iteraciones). La contraseña no se guarda en ningún lado.</li>
      <li><b>No cifrado:</b> las preferencias de apariencia (tema, fondo, densidad), los lienzos de GeoGebra y las copias de seguridad que descargás. Guardá esas copias en un lugar seguro.</li>
      <li><b>En computadoras compartidas</b> usá la contraseña con bloqueo automático, o «Borrar todo de este dispositivo» al terminar.</li></ul></details>`;
  const borrar=`<div class="seg-bloque seg-peligro"><h4>Borrar todo de este dispositivo</h4>
      <p class="hint">Borra de este navegador todos los datos de Delta: materias, apuntes, archivos, fotos, música, copias internas y la app guardada para usar sin conexión. Sirve antes de prestar o vender el dispositivo, o al terminar en una computadora compartida. No se puede deshacer.</p>
      <div class="seg-fila"><input class="inp" id="seg-aj-borrar" placeholder="Escribí BORRAR" autocomplete="off" spellcheck="false" aria-label="Escribí BORRAR para confirmar"><button type="button" class="btn danger sm" data-seg="borrar" disabled>Borrar todo</button></div></div>`;
  if(!hayCripto){
    box.innerHTML=`<p class="hint" style="margin-top:0">Este navegador no permite cifrar datos (hace falta una conexión segura HTTPS y un navegador actualizado), así que la protección con contraseña no está disponible.</p>${det}${borrar}`;
    enlazarBorrar(box);return;
  }
  if(!on){
    box.innerHTML=`<p class="hint" style="margin-top:0">Si otras personas usan este dispositivo o este navegador, protegé Delta con una contraseña: se pide al abrir, se bloquea sola si no la usás y tus datos quedan <b>cifrados</b> en el navegador.</p>
      <button type="button" class="btn sm" data-seg="mostrar">Proteger con contraseña</button>
      <form class="seg-bloque seg-act" hidden novalidate>
        ${passFld('seg-n1','Contraseña nueva (mínimo '+MIN_PASS+' caracteres)','new-password')}
        <div class="seg-medidor" aria-hidden="true"><i></i></div><p class="hint seg-fuerza" aria-live="polite"></p>
        ${passFld('seg-n2','Repetí la contraseña','new-password')}
        <label class="field"><span>Bloquear sola si no la usás durante</span>${autoSel('seg-auto',5)}</label>
        <label class="seg-chk"><input type="checkbox" id="seg-ok"> <span>Entiendo que si olvido la contraseña <b>no hay forma de recuperar</b> los datos de este dispositivo, salvo con una copia de seguridad.</span></label>
        <div class="seg-fila"><button type="submit" class="btn sm">Activar protección</button><button type="button" class="btn ghost sm" data-seg="cancelar">Cancelar</button></div>
        <p class="seg-msg" role="status" aria-live="polite"></p>
      </form>${det}${borrar}`;
    const f=$q('.seg-act',box),msg=$q('.seg-msg',f),n1=$q('#seg-n1',f);
    $q('[data-seg="mostrar"]',box).addEventListener('click',e=>{f.hidden=false;e.currentTarget.hidden=true;n1.focus();});
    $q('[data-seg="cancelar"]',f).addEventListener('click',()=>{f.hidden=true;f.reset();$q('[data-seg="mostrar"]',box).hidden=false;});
    n1.addEventListener('input',()=>medidor(f,n1.value));
    f.addEventListener('submit',async e=>{
      e.preventDefault();
      const p1=n1.value,p2=$q('#seg-n2',f).value;
      if(p1.length<MIN_PASS){msg.textContent='La contraseña tiene que tener al menos '+MIN_PASS+' caracteres.';n1.focus();return;}
      if(p1!==p2){msg.textContent='Las dos contraseñas no coinciden.';$q('#seg-n2',f).focus();return;}
      if(!$q('#seg-ok',f).checked){msg.textContent='Marcá la casilla para confirmar que lo entendiste.';return;}
      bloquearForm(f,true);msg.textContent='Preparando el cifrado…';
      try{
        await activar(p1,+$q('#seg-auto',f).value,(i,n)=>{msg.textContent='Cifrando tus datos… '+i+' de '+n;});
        n1.value='';$q('#seg-n2',f).value='';
        pintarAjustes(box);aviso('Protección activada: tus datos quedaron cifrados');
      }catch(x){console.error(x);msg.textContent='No se pudo completar el cifrado. Tus datos siguen guardados; probá de nuevo.';bloquearForm(f,false);}
    });
  }else{
    const auto=Number.isFinite(m.auto)?m.auto:5;
    box.innerHTML=`<p class="sync cloud seg-estado"><i></i>Protegida con contraseña. Tus datos están cifrados en este dispositivo.</p>
      <label class="field"><span>Bloquear sola si no la usás durante</span>${autoSel('seg-auto',auto)}</label>
      <p class="hint" style="margin-top:4px">No se bloquea mientras corre un Pomodoro, para que suene la alarma.</p>
      <div class="seg-fila"><button type="button" class="btn sm" data-seg="bloquear">Bloquear ahora <kbd>Alt</kbd>+<kbd>L</kbd></button><button type="button" class="btn ghost sm" data-seg="cambiar">Cambiar contraseña</button><button type="button" class="btn ghost sm" data-seg="quitar">Quitar la protección</button></div>
      <form class="seg-bloque seg-cambiar" hidden novalidate>
        ${passFld('seg-c0','Contraseña actual','current-password')}
        ${passFld('seg-c1','Contraseña nueva (mínimo '+MIN_PASS+' caracteres)','new-password')}
        <div class="seg-medidor" aria-hidden="true"><i></i></div><p class="hint seg-fuerza" aria-live="polite"></p>
        ${passFld('seg-c2','Repetí la contraseña nueva','new-password')}
        <div class="seg-fila"><button type="submit" class="btn sm">Guardar contraseña</button><button type="button" class="btn ghost sm" data-seg="cerrar">Cancelar</button></div>
        <p class="seg-msg" role="status" aria-live="polite"></p>
      </form>
      <form class="seg-bloque seg-quitar" hidden novalidate>
        <p class="hint" style="margin-top:0">Tus datos se van a guardar sin cifrar y Delta va a dejar de pedir contraseña.</p>
        ${passFld('seg-q0','Contraseña actual','current-password')}
        <div class="seg-fila"><button type="submit" class="btn danger sm">Quitar la protección</button><button type="button" class="btn ghost sm" data-seg="cerrar">Cancelar</button></div>
        <p class="seg-msg" role="status" aria-live="polite"></p>
      </form>
      <p class="hint">Las copias de seguridad que descargás desde Ajustes no están cifradas: guardalas en un lugar seguro.</p>${det}${borrar}`;
    $q('#seg-auto',box).addEventListener('change',e=>{const mm=leerMeta();if(mm){mm.auto=+e.target.value;guardarMeta(mm);aviso('Bloqueo automático: '+(mm.auto?AUTO_OPS.find(o=>o[0]===mm.auto)[1]:'nunca'));}});
    $q('[data-seg="bloquear"]',box).addEventListener('click',()=>bloquear());
    const fc=$q('.seg-cambiar',box),fq=$q('.seg-quitar',box);
    const abrir=f=>{[fc,fq].forEach(x=>{x.hidden=x!==f;if(x!==f)x.reset();});const i=f&&f.querySelector('input');if(i)i.focus();};
    $q('[data-seg="cambiar"]',box).addEventListener('click',()=>abrir(fc));
    $q('[data-seg="quitar"]',box).addEventListener('click',()=>abrir(fq));
    box.querySelectorAll('[data-seg="cerrar"]').forEach(b=>b.addEventListener('click',()=>abrir(null)));
    $q('#seg-c1',fc).addEventListener('input',e=>medidor(fc,e.target.value));
    fc.addEventListener('submit',async e=>{
      e.preventDefault();const msg=$q('.seg-msg',fc),a=$q('#seg-c0',fc).value,n1=$q('#seg-c1',fc).value,n2=$q('#seg-c2',fc).value;
      if(n1.length<MIN_PASS){msg.textContent='La contraseña nueva tiene que tener al menos '+MIN_PASS+' caracteres.';return;}
      if(n1!==n2){msg.textContent='Las contraseñas nuevas no coinciden.';return;}
      bloquearForm(fc,true);msg.textContent='Verificando…';
      try{if(await cambiarPass(a,n1)){pintarAjustes(box);aviso('Contraseña cambiada');}else{msg.textContent='La contraseña actual no es correcta.';bloquearForm(fc,false);}}
      catch(x){console.error(x);msg.textContent='No se pudo cambiar la contraseña.';bloquearForm(fc,false);}
    });
    fq.addEventListener('submit',async e=>{
      e.preventDefault();const msg=$q('.seg-msg',fq),a=$q('#seg-q0',fq).value;
      bloquearForm(fq,true);msg.textContent='Verificando…';
      try{
        if(!await verificar(a)){msg.textContent='La contraseña no es correcta.';bloquearForm(fq,false);return;}
        await quitarCifrado((i,n)=>{msg.textContent='Descifrando tus datos… '+i+' de '+n;});
        pintarAjustes(box);aviso('Protección quitada');
      }catch(x){console.error(x);msg.textContent='No se pudo terminar. Tus datos siguen cifrados; probá de nuevo.';bloquearForm(fq,false);}
    });
  }
  enlazarBorrar(box);
}
function enlazarBorrar(box){
  const i=$q('#seg-aj-borrar',box),b=$q('[data-seg="borrar"]',box);if(!i||!b)return;
  i.addEventListener('input',()=>{b.disabled=i.value.trim().toUpperCase()!=='BORRAR';});
  b.addEventListener('click',()=>{if(i.value.trim().toUpperCase()!=='BORRAR')return;b.disabled=true;b.textContent='Borrando…';try{if(DeltaSeg.alGuardar)DeltaSeg.alGuardar();}catch(e){}setTimeout(()=>borrarTodo(),300);});
}
function bloquearForm(f,on){f.querySelectorAll('input,button,select').forEach(x=>{x.disabled=on;});}
function medidor(f,p){
  let s=0;if(p.length>=MIN_PASS)s++;if(p.length>=12)s++;if(p.length>=16)s++;if(/[a-záéíóúñ]/.test(p)&&/[A-ZÁÉÍÓÚÑ]/.test(p))s++;if(/\d/.test(p))s++;if(/[^\wáéíóúñÁÉÍÓÚÑ]/.test(p))s++;
  if(/^(.)\1+$/.test(p)||/^(1234|abcd|qwer|pass|contra|delta|utn)/i.test(p))s=Math.min(s,1);
  const n=Math.min(4,Math.round(s*4/6)),t=['','Débil','Regular','Buena','Muy buena'][n];
  const bar=$q('.seg-medidor',f),txt=$q('.seg-fuerza',f);
  if(bar){bar.dataset.n=String(n);bar.firstElementChild.style.width=(p?Math.max(8,n*25):0)+'%';}
  if(txt)txt.textContent=p?(p.length<MIN_PASS?'Muy corta: faltan '+(MIN_PASS-p.length)+' caracteres.':t+(n<3?'. Una frase de varias palabras es más segura y fácil de recordar.':'.')):'';
}
function aviso(txt){
  const t=document.getElementById('toast');if(!t)return;
  t.textContent='';const sp=document.createElement('span');sp.textContent=txt;t.appendChild(sp);t.classList.remove('has-act');t.classList.add('show');
  clearTimeout(aviso._t);aviso._t=setTimeout(()=>t.classList.remove('show'),2600);
}
/* La app redibuja Ajustes seguido: cada vez que aparece el contenedor vacío, se completa */
new MutationObserver(()=>{const b=document.getElementById('seg-ajustes');if(b&&!b.childElementCount)pintarAjustes(b);}).observe(document.documentElement,{childList:true,subtree:true});

/* ---------- Paisajes de la bienvenida que no están en el sitio: se quitan sin onerror inline ---------- */
document.addEventListener('error',e=>{const t=e.target;if(t&&t.tagName==='IMG'&&t.hasAttribute('data-quitar-si-falla'))t.remove();},true);

/* ---------- Modo sin conexión e instalación (PWA) ---------- */
if('serviceWorker' in navigator&&(location.protocol==='https:'||location.hostname==='localhost'||location.hostname==='127.0.0.1')){
  window.addEventListener('load',()=>{navigator.serviceWorker.register('sw.js',{scope:'./'}).catch(()=>{});});
}
})();
