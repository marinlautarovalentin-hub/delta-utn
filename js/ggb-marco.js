/* Marco de GeoGebra: solo funciona dentro de Delta (mismo sitio). Carga el motor oficial
   de geogebra.org cuando la app lo pide. La app usa la API del applet directamente. */
(function(){
  'use strict';
  let dentro=false;try{dentro=window.parent!==window&&window.parent.location.origin===location.origin;}catch(e){}
  if(!dentro){document.body.textContent='Esta página es parte de Delta y no se abre sola.';return;}
  let p=null;
  window.cargarGGB=function(){
    if(window.GGBApplet)return Promise.resolve(window);
    if(p)return p;
    p=new Promise((res,rej)=>{
      const s=document.createElement('script');s.src='https://www.geogebra.org/apps/deployggb.js';s.async=true;s.referrerPolicy='no-referrer';
      s.onload=()=>window.GGBApplet?res(window):rej(new Error('ggb'));
      s.onerror=()=>{s.remove();p=null;rej(new Error('ggb'));};
      document.head.appendChild(s);
    });
    return p;
  };
})();
