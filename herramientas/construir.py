#!/usr/bin/env python3
"""Convierte la versión de escritorio de Delta (Mi-UTN.html) en el sitio web.

Uso:
    python3 herramientas/construir.py ruta/a/Mi-UTN.html

Regenera index.html, css/delta.css, js/tema.js y js/app.js. Los archivos propios
de la versión web (js/seguridad.js, js/ggb-marco.js, ggb.html, sw.js, manifest,
íconos) no se tocan. Cada cambio sobre el código original se hace buscando un
texto exacto: si una versión nueva lo cambió, el script se detiene y avisa en vez
de generar un sitio a medias.
"""
import re
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent


def reemplazar(texto, viejo, nuevo, nombre):
    n = texto.count(viejo)
    if n != 1:
        sys.exit(f"[construir] No encontré exactamente una vez el fragmento «{nombre}» (aparece {n} veces).")
    return texto.replace(viejo, nuevo)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    src = Path(sys.argv[1]).read_text(encoding="utf-8")

    # ---------- Partes del archivo original ----------
    m_style = re.search(r"<style>\n(.*?)\n</style>\n</head>", src, re.S)
    m_body = re.search(r"<body>\n(.*?)\n<script>\n\(function\(\)\{\n'use strict';\n", src, re.S)
    m_app = re.search(r"<script>\n(\(function\(\)\{\n'use strict';\n.*)\n</script>\n</body>", src, re.S)
    m_tema = re.search(r"<script>(\(function\(\)\{try\{var t=localStorage\.getItem\(\"mi-utn-tema\"\).*?)</script>", src, re.S)
    m_bv = re.search(r"<script>(/\* Bienvenida:.*?)</script>", src, re.S)
    m_icon = re.search(r'<link rel="icon" type="image/png" href="(data:image/png;base64,[A-Za-z0-9+/=]+)">', src)
    for nombre, m in [("estilos", m_style), ("cuerpo", m_body), ("app", m_app), ("tema", m_tema), ("bienvenida", m_bv), ("ícono", m_icon)]:
        if not m:
            sys.exit(f"[construir] No encontré la parte «{nombre}» en el archivo original.")

    css = m_style.group(1)
    body = m_body.group(1)
    app = m_app.group(1)

    # ---------- Cuerpo: sin manejadores inline (la política de seguridad los bloquea) ----------
    if re.search(r"\son[a-z]+=", body):
        sys.exit("[construir] El HTML del cuerpo tiene manejadores inline (onclick=...).")

    # ---------- js/app.js ----------
    # 1. Arranca solo cuando el módulo de seguridad lo permite (dispositivo desbloqueado).
    app = reemplazar(app, "(function(){\n'use strict';\n",
        "/* Delta: código de la app. Lo inicia js/seguridad.js cuando el dispositivo está desbloqueado. */\n"
        "(window.DeltaSeg?window.DeltaSeg.arrancar.bind(window.DeltaSeg):function(f){try{if(localStorage.getItem('delta-seg')){document.body.textContent='No se pudo cargar el módulo de seguridad de Delta. Recargá la página.';return;}}catch(e){}f();})(function(){\n'use strict';\n",
        "inicio de la app")
    if not app.endswith("})();"):
        sys.exit("[construir] El código de la app no termina en «})();».")
    app = app[:-len("})();")] + (
        "/* Seguridad: guardar lo pendiente antes de bloquear o de cifrar */\n"
        "if(window.DeltaSeg)window.DeltaSeg.alGuardar=()=>{try{flushPending();flushNotes();}catch(e){}};\n"
        "});\n")

    # 2. Archivos en IndexedDB: pasan por el cifrado cuando la protección está activa.
    app = reemplazar(app, "async tx(store,mode,fn){const db=await this.open();",
        "tx(store,mode,fn){const S=window.DeltaSeg;return S&&S.idbActivo(store)?S.idbTx((a,b,c)=>this.txCrudo(a,b,c),store,mode,fn):this.txCrudo(store,mode,fn);},\n"
        "  async txCrudo(store,mode,fn){const db=await this.open();",
        "LocalFiles.tx")

    # 3. pdf.js desde el propio sitio (sin depender de un CDN externo).
    app = reemplazar(app, "sc.src='https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js';",
        "sc.src='vendor/pdfjs/pdf.min.js';", "pdf.js")
    app = reemplazar(app, "L.GlobalWorkerOptions.workerSrc='https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';",
        "L.GlobalWorkerOptions.workerSrc='vendor/pdfjs/pdf.worker.min.js';", "pdf.js worker")

    # 4. Paisajes de la bienvenida: sin onerror inline.
    app = reemplazar(app, 'loading="lazy" decoding="async" onerror="this.remove()">',
        'loading="lazy" decoding="async" data-quitar-si-falla>', "paisaje onerror")
    if re.search(r"\son[a-z]+=[\"']", app):
        sys.exit("[construir] Quedó algún manejador inline (on...=) en el código de la app.")

    # 5. GeoGebra en un marco aislado (ggb.html) y sin ejecutar JavaScript de los archivos .ggb.
    app = reemplazar(app,
        "function ggbScript(){\n  if(window.GGBApplet)return Promise.resolve();\n  if(G.scriptP)return G.scriptP;\n  G.scriptP=new Promise((res,rej)=>{\n    const s=document.createElement('script');s.src=GGB_SRC;s.async=true;\n    s.onload=()=>window.GGBApplet?res():rej(new Error('ggb'));\n    s.onerror=()=>{s.remove();rej(new Error('ggb'));};\n    document.head.appendChild(s);\n  }).catch(e=>{G.scriptP=null;throw e;});\n  return G.scriptP;\n}",
        "/* GeoGebra corre en ggb.html, un marco del mismo sitio con su propia política de seguridad:\n"
        "   así la app principal no necesita permitir scripts inline. */\n"
        "function ggbScript(){\n  if(G.W&&G.W.GGBApplet)return Promise.resolve(G.W);\n  if(G.scriptP)return G.scriptP;\n"
        "  G.scriptP=new Promise((res,rej)=>{\n    const host=$('#ggb-applet');if(!host){rej(new Error('ggb'));return;}\n"
        "    let f=host.querySelector('iframe.ggb-frame');if(f)f.remove();\n"
        "    f=document.createElement('iframe');f.className='ggb-frame';f.title='GeoGebra';f.setAttribute('referrerpolicy','no-referrer');\n"
        "    f.onload=()=>{const w=f.contentWindow;if(!w||typeof w.cargarGGB!=='function'){rej(new Error('ggb'));return;}w.cargarGGB().then(()=>{G.W=w;res(w);},rej);};\n"
        "    f.onerror=()=>rej(new Error('ggb'));f.src='ggb.html';host.appendChild(f);\n"
        "  }).catch(e=>{G.scriptP=null;G.W=null;const h=$('#ggb-applet'),fr=h&&h.querySelector('iframe.ggb-frame');if(fr)fr.remove();throw e;});\n"
        "  return G.scriptP;\n}",
        "ggbScript")
    app = reemplazar(app, "if(navigator.onLine===false&&!window.GGBApplet)", "if(navigator.onLine===false&&!(G.W&&G.W.GGBApplet))", "ggb sin conexión")
    app = reemplazar(app, "host.classList.remove('listo');host.innerHTML='';", "host.classList.remove('listo');", "ggb host")
    app = reemplazar(app, "const el=document.createElement('div');el.id='ggb-el-'+gen;host.appendChild(el);",
        "const W=G.W,D=W.document,caja=D.getElementById('g');if(!caja){G.estado='error';ggbLoader('error');return;}caja.innerHTML='';const el=D.createElement('div');el.id='ggb-el-'+gen;caja.appendChild(el);",
        "ggb contenedor")
    app = reemplazar(app, "enableRightClick:true,useBrowserForJS:true,", "enableRightClick:true,useBrowserForJS:true,disableJavaScript:true,", "ggb sin js")
    app = reemplazar(app, "try{new GGBApplet(p,true).inject(el.id);}", "try{new W.GGBApplet(p,true).inject(el.id);}", "ggb inject")

    # 5b. PDF: en celulares sin visor de PDF integrado se muestra con pdf.js (incluido en el sitio).
    app = reemplazar(app, "if(k==='pdf'&&OFFLINE){box.innerHTML=", "if(k==='pdf'&&OFFLINE&&navigator.pdfViewerEnabled!==false){box.innerHTML=", "visor de PDF")

    # 5c. Paisajes en alta calidad: si el sitio no trae la carpeta «paisajes», no se piden (evita errores 404)
    #     y se usan las versiones livianas que vienen dentro de la app, igual que en la versión de escritorio.
    if not (RAIZ / "paisajes").is_dir():
        app = reemplazar(app, "(await bvProbar('paisajes/'+f.pz+'.avif'))||(await bvProbar('paisajes/'+f.pz+'.webp'))||f.lqip||''", "f.lqip||''", "fondo paisaje")
        app = reemplazar(app, "else{u=await bvProbar('paisajes/'+p.archivo+'.avif');if(!u)u=await bvProbar('paisajes/'+p.archivo+'.webp');}", "else{u='';}", "bienvenida paisaje")
        app = reemplazar(app, '<img src="paisajes/${p.archivo}.webp" alt="" loading="lazy" decoding="async" data-quitar-si-falla>', '<img src="${esc(p.lqip||\'\')}" alt="" decoding="async" data-quitar-si-falla>', "miniatura paisaje")

    # 6. Ajustes: sección de seguridad y textos de la versión web.
    app = reemplazar(app,
        "'Versión de escritorio: funciona sin internet y todo se guarda en esta computadora, archivos incluidos. No borres los datos de navegación del navegador, porque ahí quedan guardados. Para pasar datos desde la app web, descargá una copia allá y restaurala acá.'",
        "'Versión web: todo se guarda solo en este dispositivo y en este navegador, archivos incluidos; nada se sube a internet. No borres los datos de navegación de este sitio. Para pasar tus datos a otro dispositivo, descargá una copia acá y restaurala allá.'",
        "texto de guardado")
    app = reemplazar(app, "<p class=\"sync ${sync[0]}\"><i></i>${sync[1]}</p>\n      <h3>Avisos de Windows</h3>",
        "<p class=\"sync ${sync[0]}\"><i></i>${sync[1]}</p>\n      <h3>Seguridad y privacidad</h3>\n      <div id=\"seg-ajustes\" class=\"seg-aj\"></div>\n      <h3>Avisos</h3>",
        "sección de seguridad")
    app = reemplazar(app, "Delta, versión ${APP_VER}${OFFLINE?' para escritorio':''}. Atajos:", "Delta, versión ${APP_VER}${OFFLINE?' web':''}. Atajos: Alt+L para bloquear (con contraseña),", "versión")

    # ---------- css/delta.css ----------
    css = reemplazar(css, ".ggb-applet>div,.ggb-applet article{max-width:none!important}",
        ".ggb-applet>div,.ggb-applet article{max-width:none!important}\n.ggb-frame{position:absolute;inset:0;width:100%;height:100%;border:0;display:block;background:#fff}",
        "estilo ggb")
    seg_css = (RAIZ / "herramientas" / "seguridad.css").read_text(encoding="utf-8")
    css = "/* Delta: estilos de la app (generado por herramientas/construir.py) */\n" + css + "\n\n" + seg_css

    # ---------- js/tema.js ----------
    tema = ("/* Tema y bienvenida: se aplican antes de dibujar la página para que no parpadee */\n"
            + m_tema.group(1).strip() + "\n" + m_bv.group(1).strip() + "\n")

    # ---------- index.html ----------
    plantilla = (RAIZ / "herramientas" / "plantilla-index.html").read_text(encoding="utf-8")
    html = plantilla.replace("{{ICONO}}", m_icon.group(1)).replace("{{CUERPO}}", body)

    (RAIZ / "css").mkdir(exist_ok=True)
    (RAIZ / "js").mkdir(exist_ok=True)
    (RAIZ / "index.html").write_text(html, encoding="utf-8")
    (RAIZ / "css" / "delta.css").write_text(css, encoding="utf-8")
    (RAIZ / "js" / "tema.js").write_text(tema, encoding="utf-8")
    (RAIZ / "js" / "app.js").write_text(app + "\n", encoding="utf-8")
    print("[construir] Listo: index.html, css/delta.css, js/tema.js, js/app.js")


if __name__ == "__main__":
    main()
