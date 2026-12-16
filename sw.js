/* Delta · modo sin conexión.
   Guarda solo los archivos del propio sitio (nunca tus datos, que viven en el navegador).
   Primero intenta la red para recibir siempre la última versión; sin conexión usa la copia guardada. */
const VERSION='delta-web-27.1';
const ARCHIVOS=['./','index.html','ggb.html','manifest.webmanifest','css/delta.css','js/tema.js','js/seguridad.js','js/app.js','js/ggb-marco.js',
  'vendor/tweetnacl/nacl-fast.min.js','vendor/pdfjs/pdf.min.js','vendor/pdfjs/pdf.worker.min.js',
  'icons/icon-192.png','icons/icon-512.png','icons/maskable-512.png','icons/apple-touch-icon.png','icons/favicon.ico'];
const FIJOS=/\/(vendor|icons)\//; /* no cambian entre versiones: primero la copia guardada */

self.addEventListener('install',e=>{
  e.waitUntil(caches.open(VERSION).then(c=>c.addAll(ARCHIVOS)).then(()=>self.skipWaiting()));
});
self.addEventListener('activate',e=>{
  e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==VERSION).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));
});
self.addEventListener('fetch',e=>{
  const r=e.request;
  if(r.method!=='GET')return;
  const u=new URL(r.url);
  if(u.origin!==self.location.origin)return; /* GeoGebra y cualquier otro sitio: sin intervenir */
  const guardar=res=>{if(res&&res.ok&&res.type==='basic'){const c=res.clone();caches.open(VERSION).then(x=>x.put(r,c)).catch(()=>{});}return res;};
  const copia=()=>caches.match(r,{ignoreSearch:true}).then(x=>x||(r.mode==='navigate'?caches.match('index.html'):Response.error()));
  if(FIJOS.test(u.pathname)){e.respondWith(caches.match(r).then(x=>x||fetch(r).then(guardar)));return;}
  e.respondWith(fetch(r).then(guardar).catch(copia));
});
