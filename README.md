# zorro-panel

Panel web para administrar decos (Android TV) de forma remota.
Es un frontend estático servido por GitHub Pages, con backend en Supabase.

En vivo: https://maicolgonzalez32.github.io/zorro-panel/

## Archivos

- **index.html** — El panel completo en una sola página (HTML + JavaScript). Es lo que se ve en la página en vivo.
- **schema.sql** — Todo el esquema de la base de datos de Supabase en un solo archivo: extensiones, tablas, seguridad (RLS), funciones y permisos. Es la referencia única y refleja el estado real de la base. Es idempotente: se puede correr completo en el SQL Editor de Supabase sin romper lo existente.
- **preview.html** — Vista previa / maqueta del panel.
- **README.md** — Este archivo.

## Cómo funciona

- El panel usa la llave pública de Supabase y solo llama funciones `security definer`; no hay acceso directo a las tablas (RLS activo en todas).
- Cada deco corre un APK (el "comunicador") que se registra, pide sus órdenes, las ejecuta y reporta el resultado.
- Los APK se suben desde Supabase → Storage → bucket `apps` (solo el dueño de la cuenta; la llave pública no puede subir).

## Base de datos

Para recrear o revisar la base, correr `schema.sql` en el SQL Editor de Supabase. El historial de migraciones viejas queda en el historial de Git.
