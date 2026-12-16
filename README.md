# AH — Studio (hub)

Hub de gestión de AH: proyectos y propuestas, clientes, marketing, finanzas, marca y servicios.
Se publica en **Cloudflare Pages**, guarda los datos en **Cloudflare D1** y el acceso lo protege una **contraseña** propia del hub.

## Qué hay acá

- `public/` — la página (index.html y los archivos de marca).
- `functions/api/[[path]].js` — la API que lee y escribe en la base. Solo responde con una sesión iniciada con la contraseña (dura 30 días; tras 8 intentos fallidos en 15 minutos bloquea esa conexión).
- La tabla de la base se crea sola la primera vez.

## Puesta en marcha (una sola vez, unos 15 minutos)

1. **Crear la base.** En Cloudflare: Storage & Databases › D1 › Create. Nombre: `ah-studio`.
2. **Crear el sitio.** Workers & Pages › Create › Pages › Connect to Git. Elegí este repositorio.
   - Framework preset: None. Build command: vacío. Build output directory: `public`.
3. **Conectar la base.** En el proyecto: Settings › Bindings › Add › D1 database. Variable name: `DB`. Base: `ah-studio`.
4. **Poner la contraseña.** En el proyecto: Settings › Variables and Secrets › Add. Type: **Secret**. Variable name: `HUB_PASSWORD`. Value: una contraseña de 10 caracteres o más que no uses en otro lado. Guardá.
   - Para cambiarla después, editá ese secreto y volvé a publicar: todas las sesiones abiertas se cierran.
5. **Volver a publicar.** Deployments › en la última publicación, ⋯ › Retry deployment (la base y la contraseña se aplican en la próxima publicación).
6. **Entrar.** Abrí el sitio y escribí la contraseña.
7. **Cargar los datos actuales.** Tocá "Datos y copia" › Importar copia y elegí `AH-datos-para-importar.json`.

## Copias de seguridad

"Datos y copia" › Exportar copia JSON descarga todo. Conviene hacerlo una vez por mes.
