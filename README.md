# AH — Studio (hub)

Hub de gestión de AH: proyectos y propuestas, clientes, marketing, finanzas, marca y servicios.
Se publica en **Cloudflare Pages**, guarda los datos en **Cloudflare D1** y el acceso lo protege **Cloudflare Access** (login por email).

## Qué hay acá

- `public/` — la página (index.html y los archivos de marca).
- `functions/api/[[path]].js` — la API que lee y escribe en la base. Solo responde si la sesión de Access es válida.
- La tabla de la base se crea sola la primera vez.

## Puesta en marcha (una sola vez, unos 15 minutos)

1. **Crear la base.** En Cloudflare: Storage & Databases › D1 › Create. Nombre: `ah-studio`.
2. **Crear el sitio.** Workers & Pages › Create › Pages › Connect to Git. Elegí este repositorio.
   - Framework preset: None. Build command: vacío. Build output directory: `public`.
3. **Conectar la base.** En el proyecto: Settings › Bindings › Add › D1 database. Variable name: `DB`. Base: `ah-studio`.
4. **Activar el login.** En el proyecto: Settings › General › Enable access policy. Después, en Zero Trust › Access › Applications, abrí esa aplicación › Configure, y en Public hostname borrá el `*` del subdominio para que proteja el sitio principal. Volvé a Settings › General y activá otra vez la política para los previews.
   - En la política, dejá como regla "Emails" con tu email. Así solo vos entrás (te llega un código por mail).
5. **Pasarle los datos del login a la API.** En el proyecto: Settings › Variables and Secrets › Add:
   - `TEAM_DOMAIN`: tu dominio de equipo de Zero Trust (ej. `mi-equipo.cloudflareaccess.com`, está en Zero Trust › Settings).
   - `POLICY_AUD`: el "Application Audience (AUD) Tag" de la aplicación de Access del paso 4.
6. **Volver a publicar.** Deployments › Retry deployment (las variables y la base se aplican en la próxima publicación).
7. **Cargar los datos actuales.** Entrá al sitio, tocá "Datos y copia" › Importar copia y elegí `AH-datos-para-importar.json`.

## Copias de seguridad

"Datos y copia" › Exportar copia JSON descarga todo. Conviene hacerlo una vez por mes.
