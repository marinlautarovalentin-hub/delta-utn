# Seguridad y privacidad de Delta (versión web)

Delta guarda información personal: notas, materias aprobadas, fechas de exámenes, apuntes, archivos, fotos y datos del gimnasio. Esta versión web está pensada para que esos datos **no salgan nunca del dispositivo** y para que, si alguien más usa el mismo celular o la misma computadora, no pueda verlos.

## Resumen

| Riesgo | Cómo lo cubre Delta |
|---|---|
| Que los datos se filtren desde un servidor | **No hay servidor ni cuentas.** El sitio es estático (GitHub Pages). Todo se guarda en el navegador de cada dispositivo (localStorage e IndexedDB) y nada se envía a internet. |
| Que alguien intercepte la conexión | Solo **HTTPS** (GitHub Pages lo obliga y `github.io` está en la lista HSTS de los navegadores). |
| Que otra persona abra Delta en tu dispositivo | **Bloqueo con contraseña** opcional, **bloqueo automático** por inactividad y **Bloquear ahora** (Alt+L). |
| Que alguien lea los datos guardados en el navegador (herramientas de desarrollador, copia del perfil, otra página del mismo sitio) | Con la contraseña activa, los datos quedan **cifrados en reposo**. |
| Código malicioso inyectado en la página (XSS) | **Política de seguridad de contenido (CSP) estricta**: solo se ejecutan los scripts del propio sitio, no se permiten scripts inline ni `eval`, y la página no puede enviar datos a otros sitios. Además, todo el HTML de los apuntes pasa por un filtro de lista blanca y todo lo que se importa se valida. |
| Archivos de GeoGebra con JavaScript escondido | GeoGebra corre **aislado en un marco aparte** (`ggb.html`) y con `disableJavaScript`, así que los scripts que vengan dentro de un `.ggb` no se ejecutan. |
| Que otra página muestre Delta dentro de un marco para engañarte (clickjacking) | Delta se niega a funcionar dentro de un sitio ajeno. |
| Librerías de terceros comprometidas | pdf.js y tweetnacl vienen **dentro del sitio** (versiones fijas de npm, con su licencia); no se cargan desde un CDN. |
| Prestar, vender o dejar una computadora compartida | **Borrar todo de este dispositivo**: elimina datos, archivos, copias internas y la app guardada sin conexión. |

## Cifrado

Se activa en **Ajustes → Seguridad y privacidad → Proteger con contraseña**.

- **Clave de datos**: 256 bits aleatorios generados en el dispositivo.
- **Contraseña**: mínimo 8 caracteres. De ella se deriva una clave con **PBKDF2-SHA256, 600.000 iteraciones** y sal aleatoria (la recomendación de OWASP). Esa clave solo sirve para "envolver" la clave de datos (XSalsa20-Poly1305). **La contraseña no se guarda en ningún lado**; cambiarla no obliga a volver a cifrar todo.
- **localStorage** (estado principal: materias, notas, fechas, tareas, objetivos, progreso; gimnasio; apuntes viejos): XSalsa20-Poly1305 con la librería auditada **tweetnacl**. Es síncrono a propósito, para que lo último que escribís se guarde aunque cierres la pestaña en ese momento.
- **IndexedDB** (archivos subidos, apuntes escritos y sus versiones, puntos de restauración, fotos de fondo, música): **AES-256-GCM** con Web Crypto.
- Las dos claves de trabajo salen de la clave de datos con HKDF-SHA256, cada una con su propio uso.
- Mientras Delta está desbloqueada, las claves viven solo en la memoria de la pestaña. Al bloquear, la página se recarga y se descartan.
- Si se corta la luz o se cierra la pestaña a mitad del cifrado (o del descifrado), al desbloquear la próxima vez el proceso se termina solo. Delta lee tanto datos cifrados como sin cifrar, así que no se pierde nada.
- Si un dato no se puede descifrar con la contraseña correcta (por ejemplo, porque el archivo está dañado), Delta **no arranca**, para no pisar tus datos con una versión vacía.

### Qué no se cifra

- Preferencias de apariencia (tema, densidad, fondo, música elegida): se necesitan para dibujar la pantalla antes de desbloquear y no son personales.
- Los lienzos de GeoGebra (dibujos matemáticos).
- **Las copias de seguridad que descargás** (.zip o .json): están pensadas para poder restaurarlas en otro dispositivo. Guardalas en un lugar seguro.

### Si olvidás la contraseña

No hay recuperación: es la garantía de que nadie más puede abrir tus datos. Desde la pantalla de bloqueo podés borrar todo y restaurar una copia de seguridad.

## Límites que conviene conocer

- **El navegador es la caja fuerte.** Si el dispositivo tiene un virus o una extensión maliciosa con permiso para leer todas las páginas, puede ver lo que Delta muestra en pantalla mientras está desbloqueada. Usá el bloqueo del propio dispositivo (PIN, huella) y mantené el navegador actualizado.
- **Mismo sitio, mismos datos.** En GitHub Pages, todos los proyectos de una misma cuenta comparten la dirección `usuario.github.io`. Una página que publiques en otro repositorio de la misma cuenta podría leer los datos que no estén cifrados. Recomendación: no publiques otros proyectos de terceros en la misma cuenta, o activá la contraseña (con ella, otra página solo ve datos cifrados).
- **GitHub Pages no permite cabeceras HTTP propias**, así que la política de seguridad va en una etiqueta `<meta>`. Cubre todo salvo `frame-ancestors`, que se reemplaza con la verificación de marcos en `js/seguridad.js`.
- **iPhone y Safari**: Safari puede borrar los datos de sitios que no visitás durante 7 días. **Agregá Delta a la pantalla de inicio** (Compartir → Agregar a inicio): así queda como app y Safari no los borra. Igual, descargá una copia de seguridad cada tanto.
- **GeoGebra** se descarga de geogebra.org cuando abrís esa herramienta (lo único que necesita internet). Corre aislado, sin acceso a la página principal más allá de lo que Delta le pide (dibujar y devolver el lienzo).

## Cambios de seguridad respecto de la versión de escritorio

1. Se separó el código en archivos (`js/app.js`, `css/delta.css`) para poder aplicar una CSP sin `unsafe-inline` en scripts.
2. Se eliminó el único manejador inline (`onerror` en las miniaturas de paisajes).
3. **Corregido:** un archivo `.ggb` con un botón programado en JavaScript podía ejecutar código dentro de Delta al tocarlo (también en la versión de escritorio). Ahora GeoGebra usa `disableJavaScript: true` y corre en un marco aislado.
4. pdf.js deja de cargarse desde cdnjs: viene incluido en el sitio.
5. Nuevo módulo `js/seguridad.js`: bloqueo, cifrado, bloqueo automático, borrado total, anti-clickjacking y modo sin conexión.
6. `Referrer-Policy: no-referrer` y `noindex`: el sitio no se indexa en buscadores ni filtra su dirección al abrir enlaces.

## Pruebas realizadas

Con Chromium (escritorio y emulación de iPhone 13) se comprobó: la app arranca sin violaciones de la CSP; al activar la contraseña, el estado, el gimnasio, los archivos, los apuntes y los puntos de restauración quedan cifrados y la contraseña no aparece en ningún lado; con la página recargada la app no muestra nada hasta desbloquear; la contraseña incorrecta se rechaza; Alt+L bloquea; cambiar la contraseña invalida la anterior; un archivo subido con la protección activa se guarda cifrado y se ve bien después de desbloquear; GeoGebra funciona dentro del marco aislado y no ejecuta JavaScript de archivos; la app abre sin internet; quitar la protección descifra todo; "Borrar todo" deja el navegador vacío.
