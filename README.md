# Delta (versión web)

Organizador de la carrera de Ingeniería Industrial (UTN FRSR): materias y correlativas, ruta crítica, agenda, tareas, Pomodoro, apuntes con fórmulas, objetivos, herramientas de estudio (GeoGebra y tabla periódica) y gimnasio.

Es la misma app de la versión de escritorio 27, convertida en un sitio web que se abre desde cualquier navegador: computadora, celular o tablet.

## Cómo se usa

- Entrá a **https://marinlautarovalentin-hub.github.io/delta-utn/** desde el navegador. No hace falta crear una cuenta.
- **Instalarla como app** (opcional, recomendado):
  - Android / Chrome: menú ⋮ → *Instalar app* (o *Agregar a la pantalla principal*).
  - iPhone / Safari: botón Compartir → *Agregar a inicio*.
  - Computadora (Chrome o Edge): ícono de instalar en la barra de direcciones.
- Después de la primera visita **funciona sin internet** (salvo GeoGebra, que se carga desde geogebra.org).

## Tus datos

- Se guardan **solo en el dispositivo y el navegador donde los cargás**. No hay servidor: nada se sube a internet y nadie más puede verlos.
- Cada dispositivo tiene sus propios datos. Para pasarlos de uno a otro: *Ajustes → Descargar copia completa* en uno y *Restaurar copia* en el otro. Eso también sirve para traer tus datos desde la versión de escritorio.
- **Protegé tus datos con contraseña** en *Ajustes → Seguridad y privacidad*: se pide al abrir, se bloquea sola por inactividad y los datos quedan cifrados. Detalles en [SEGURIDAD.md](SEGURIDAD.md).
- En computadoras compartidas, al terminar usá *Ajustes → Borrar todo de este dispositivo*.

## Estructura

| Archivo | Qué es |
|---|---|
| `index.html` | Página principal, con la política de seguridad de contenido |
| `js/app.js`, `css/delta.css`, `js/tema.js` | La app (generados desde la versión de escritorio) |
| `js/seguridad.js` | Bloqueo, cifrado, borrado, anti-clickjacking y modo sin conexión |
| `ggb.html`, `js/ggb-marco.js` | GeoGebra aislado en su propio marco |
| `sw.js`, `manifest.webmanifest`, `icons/` | App instalable y sin conexión |
| `vendor/` | pdf.js 3.11.174 y tweetnacl 1.0.3, con sus licencias |
| `herramientas/` | Script para regenerar el sitio desde una versión nueva de escritorio |

## Actualizar con una versión nueva de escritorio

```bash
python3 herramientas/construir.py ruta/a/Mi-UTN.html
```

Regenera `index.html`, `css/delta.css`, `js/tema.js` y `js/app.js`. Si la versión nueva cambió alguna parte que el script modifica, se detiene y avisa cuál. Después, subí también el número de `VERSION` en `sw.js` para que los dispositivos reciban la actualización.

Para tener los paisajes en alta calidad, copiá la carpeta `paisajes` de la versión 12 en la raíz del sitio y volvé a ejecutar el script.
