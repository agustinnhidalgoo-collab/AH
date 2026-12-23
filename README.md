# AH — Studio (hub)

Hub de gestión de AH: proyectos y propuestas, clientes, marketing, finanzas, marca y servicios.
Se publica en **Cloudflare Pages**, guarda los datos en **Cloudflare D1** y cada persona entra con su **usuario y contraseña**.

## Qué hay acá

- `public/` — la página (index.html y los archivos de marca).
- `functions/api/[[path]].js` — la API que lee y escribe en la base. Solo responde con una sesión iniciada (dura 30 días; tras 8 intentos fallidos en 15 minutos bloquea esa conexión). Las contraseñas se guardan cifradas (PBKDF2), nunca en texto.
- La tabla de la base se crea sola la primera vez.

## Puesta en marcha (una sola vez, unos 15 minutos)

1. **Crear la base.** En Cloudflare: Storage & Databases › D1 › Create. Nombre: `ah-studio`.
2. **Crear el sitio.** Workers & Pages › Create › Pages › Connect to Git. Elegí este repositorio.
   - Framework preset: None. Build command: vacío. Build output directory: `public`.
3. **Conectar la base.** En el proyecto: Settings › Bindings › Add › D1 database. Variable name: `DB`. Base: `ah-studio`.
4. **Poner la clave de instalación.** En el proyecto: Settings › Variables and Secrets › Add. Type: **Secret**. Variable name: `HUB_PASSWORD`. Value: una clave de 10 caracteres o más que no uses en otro lado. Guardá.
   - Solo se usa para crear el primer usuario y para firmar las sesiones. Si la cambiás, todas las sesiones se cierran (los usuarios siguen existiendo).
5. **Volver a publicar.** Deployments › en la última publicación, ⋯ › Retry deployment (la base y la clave se aplican en la próxima publicación).
6. **Crear tu usuario.** Abrí el sitio: la primera vez pide la clave de instalación, un usuario y una contraseña. Ese usuario queda como administrador.
7. **Cargar los datos actuales.** Tocá "Datos y copia" › Importar copia y elegí `AH-datos-para-importar.json`.

## Usuarios

En "Datos y copia" › Usuarios, un administrador agrega personas (usuario, contraseña inicial y rol), les pone una contraseña nueva o las borra. Todos ven y editan los mismos datos; solo los administradores gestionan usuarios. Cada uno cambia su contraseña en "Datos y copia" › Mi cuenta.

## Copias de seguridad

"Datos y copia" › Exportar copia JSON descarga todo. Conviene hacerlo una vez por mes.
