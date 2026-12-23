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
4. **Crear tu usuario.** Abrí el sitio apenas se publique: la primera persona que entra elige usuario y contraseña y queda como administrador. Hacelo enseguida, antes de pasarle el link a nadie.
5. **Cargar los datos actuales.** Tocá "Datos y copia" › Importar copia y elegí `AH-datos-para-importar.json`.

No hace falta ninguna variable: la clave que firma las sesiones se genera sola y queda en la base. Opcional: si agregás un Secret `HUB_PASSWORD`, el primer usuario solo se puede crear escribiendo esa clave.

## Videos de los reels (recomendado)

En el plan gratis cada base D1 tiene un tope de 500 MB. Para que los videos no llenen la base del hub, van a una base aparte:

1. Storage & Databases › D1 › Create. Nombre: `ah-videos`.
2. En el proyecto: Settings › Bindings › Add › D1 database. Variable name: `VIDEOS`. Base: `ah-videos`.
3. Deployments › Retry deployment.

Con esa base hay 450 MB para videos. Sin ella, los videos usan la base principal con un tope de 150 MB, para no poner en riesgo el resto de los datos.

## Usuarios

En "Datos y copia" › Usuarios, un administrador agrega personas (usuario, contraseña inicial y rol), les pone una contraseña nueva o las borra. Todos ven y editan los mismos datos; solo los administradores gestionan usuarios. Cada uno cambia su contraseña en "Datos y copia" › Mi cuenta.

## Copias de seguridad

"Datos y copia" › Exportar copia JSON descarga todo. Conviene hacerlo una vez por mes.
