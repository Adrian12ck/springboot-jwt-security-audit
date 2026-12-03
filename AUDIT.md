# Auditoría de seguridad: API Spring Boot + JWT

Auditoría de mi propia API de gestión de reuniones (Spring Boot 3.4, Spring Security, JWT con jjwt 0.12, H2), que desarrollé como primer proyecto full stack con Angular.

He atacado la API como lo haría un atacante externo, he documentado cada fallo con una prueba de concepto reproducible y lo he corregido.

- **Versión vulnerable:** etiqueta [`v1-vulnerable`](../../tree/v1-vulnerable)
- **Versión corregida:** rama `main`
- **Pruebas de concepto:** [`poc/poc.sh`](poc/poc.sh) y [`poc/forge_jwt.py`](poc/forge_jwt.py)

## Resumen

Encontré **7 hallazgos: 3 críticos, 1 alto, 1 medio, 1 bajo y 1 informativo** (este último fue una decisión de diseño, no un fallo). Cualquier persona sin cuenta podía convertirse en administrador de tres formas distintas: registrándose con el rol de admin, sobrescribiendo la cuenta del admin o falsificando un token. Todos los fallos críticos y altos están corregidos en `main`.

| # | Vulnerabilidad | Categoría (OWASP) | Gravedad | Estado |
|---|----------------|-------------------|----------|--------|
| 1 | Asignación masiva en el registro: escalada a admin y toma de la cuenta del admin | API3:2023 Broken Object Property Level Authorization | Crítica | Corregida |
| 2 | Secreto JWT en el código fuente público: falsificación de tokens | A02:2021 Cryptographic Failures | Crítica | Corregida |
| 3 | Repositorio de usuarios expuesto por Spring Data REST (hashes y cambio de rol) | API1:2023 Broken Object Level Authorization / A01:2021 | Crítica | Corregida |
| 4 | Un usuario normal puede crear, modificar y borrar todos los datos | API5:2023 Broken Function Level Authorization | Alta | Corregida |
| 5 | Errores ocultos tras un 403 vacío; token inválido sin controlar | A05:2021 Security Misconfiguration | Baja | Corregida |
| 6 | Credenciales por defecto (`admin`/`admin`) en el README | A07:2021 Identification and Authentication Failures | Informativa (por diseño) | Retiradas del README |
| 7 | Nombres de usuario duplicados: bloquear el login de cualquier cuenta | API4:2023 / A04:2021 Insecure Design | Media | Corregida |

## Metodología

1. Revisión del código de seguridad (`SecurityConfig`, `JwtTokenUtil`, `JwtAuthFilter`, `UserController`, modelos y repositorios).
2. Explotación manual con `curl` contra la API en local (`localhost:8080`).
3. Corrección y repetición de las mismas pruebas para verificar que ya no funcionan.

Resultados completos: [`poc/resultado-v1.txt`](poc/resultado-v1.txt) (vulnerable) y [`poc/resultado-main.txt`](poc/resultado-main.txt) (corregida).

---

## 1. Asignación masiva en el registro → escalada a administrador

**Descripción.** `POST /auth/addNewUser` es público y recibía directamente la entidad JPA `User`, que se guardaba sin filtrar. El cliente podía rellenar cualquier campo de la entidad, incluido `roles` e `id`.

**Prueba de concepto (1a: registrarse como admin).**

```bash
curl -i -X POST http://localhost:8080/auth/addNewUser \
  -H "Content-Type: application/json" \
  -d '{"username":"hacker","password":"hacker123","email":"hacker@test.com","roles":"ROLE_ADMIN"}'
```

Con el token de `hacker`, `GET /auth/admin/adminProfile` responde `200 Welcome to Admin Profile`.

Resultado real (versión `v1-vulnerable`):

```
POST /auth/addNewUser  {"username":"hacker", ..., "roles":"ROLE_ADMIN"}
HTTP/1.1 200
User Added Successfully

GET /auth/admin/adminProfile   (token de hacker)
HTTP/1.1 200
Welcome to Admin Profile
```

**Prueba de concepto (1b: tomar la cuenta del admin).** Enviando el `id` del administrador (2001), JPA no crea un usuario nuevo: hace un `merge` y **sobrescribe la cuenta del admin** con la contraseña del atacante.

```bash
curl -i -X POST http://localhost:8080/auth/addNewUser \
  -H "Content-Type: application/json" \
  -d '{"id":2001,"username":"admin","password":"tomada123","email":"x@test.com","roles":"ROLE_ADMIN"}'
```

Resultado real:

```
POST /auth/addNewUser  {"id":2001,"username":"admin","password":"tomada123", ...}
HTTP/1.1 200
User Added Successfully

POST /auth/login  {"username":"admin","password":"tomada123"}
HTTP/1.1 200
{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsImlhdCI6MTc5NjI5OTE1OCwiZXhwIjoxNzk2MzAwOTU4fQ.LtHc6OUF..."}
```

**Impacto.** Cualquier persona sin cuenta obtiene control total de la aplicación, o deja al administrador legítimo sin acceso.

**Corrección.** El registro ahora recibe un DTO (`RegisterRequest`) con solo `username`, `password` y `email`. El servidor fija `roles = ROLE_USER` y el `id` lo genera la base de datos. También se comprueba que el usuario no exista (409) y que los campos no estén vacíos (400).

**Verificación.** La misma petición crea un usuario con `ROLE_USER` (el campo `roles` se ignora) y `adminProfile` devuelve 403. La petición con `id: 2001` devuelve `409 Username already exists`.

---

## 2. Secreto del JWT en el código fuente → falsificación de tokens

**Descripción.** La clave HMAC que firma los tokens estaba escrita en `JwtTokenUtil.SECRET` y publicada en GitHub. Quien conoce la clave puede firmar tokens válidos para **cualquier usuario** sin conocer su contraseña.

**Prueba de concepto.** [`poc/forge_jwt.py`](poc/forge_jwt.py) genera un token para `admin` solo con la librería estándar de Python. Para comprobar que la clave es la correcta, reproduje con ella la firma exacta de un token legítimo emitido por la API.

```bash
TOKEN=$(python poc/forge_jwt.py admin)
curl -i http://localhost:8080/auth/admin/adminProfile -H "Authorization: Bearer $TOKEN"
# HTTP/1.1 200  ->  Welcome to Admin Profile
```

Resultado real: el token falsificado es **idéntico, carácter por carácter**, al que la API emitió legítimamente al admin en el mismo segundo, lo que demuestra que la clave es la real:

```
Token emitido por la API (login admin): eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsImlhdCI6MTc5NjI5OTE1OCwiZXhwIjoxNzk2MzAwOTU4fQ.LtHc6OUFpBfy_FGtXTskXEMXtUyEiKflpg6ndkZfRDA
Token falsificado (forge_jwt.py):       eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsImlhdCI6MTc5NjI5OTE1OCwiZXhwIjoxNzk2MzAwOTU4fQ.LtHc6OUFpBfy_FGtXTskXEMXtUyEiKflpg6ndkZfRDA

GET /auth/admin/adminProfile  (token falsificado)
HTTP/1.1 200
Welcome to Admin Profile
```

**Impacto.** Suplantación de cualquier usuario, incluido el administrador, sin credenciales.

**Corrección.** La clave se lee de la variable de entorno `JWT_SECRET` (`jwt.secret: ${JWT_SECRET}`). Si falta o es menor de 256 bits, la aplicación no arranca. La clave antigua queda inservible porque ya no se usa.

```bash
export JWT_SECRET=$(openssl rand -base64 32)
```

**Verificación.** El token falsificado con la clave antigua devuelve `401 Invalid or expired token`.

---

## 3. Repositorio de usuarios expuesto por Spring Data REST

**Descripción.** Spring Data REST publica por defecto **todos** los repositorios públicos. `UserRepository` no estaba excluido, así que existía `/api/rest/users`, accesible para cualquier usuario autenticado.

**Prueba de concepto.**

```bash
curl -i http://localhost:8080/api/rest/users -H "Authorization: Bearer <token de usuario normal>"
```

Resultado real (con el token de un usuario normal):

```json
HTTP/1.1 200
Content-Type: application/hal+json

{ "_embedded" : { "users" : [
  { "username" : "pepe2",  "password" : "$2a$10$e3nM0Qogob...", "email" : "pepe2@test.com",  "roles" : "ROLE_USER" },
  { "username" : "hacker", "password" : "$2a$10$kfaYw4KNpn...", "email" : "hacker@test.com", "roles" : "ROLE_ADMIN" },
  ...
```

**Impacto.** Fuga de emails, roles y hashes de contraseñas (que se pueden intentar crackear offline). Además, al estar expuesto con todos los métodos, un usuario normal podía modificar usuarios (`PATCH`, por ejemplo cambiarse el rol a `ROLE_ADMIN`) o borrarlos.

**Corrección.** `@RepositoryRestResource(exported = false)` en `UserRepository`.

**Verificación.** `/api/rest/users` devuelve 404.

---

## 4. Control de acceso por función ausente en la API

**Descripción.** La regla `/api/**` permitía a `ROLE_USER` **cualquier método HTTP**. Con Spring Data REST y los controladores REST, un usuario normal podía crear, modificar y borrar personas y reuniones.

**Prueba de concepto.**

```bash
curl -i -X PATCH http://localhost:8080/api/rest/personas/1 \
  -H "Authorization: Bearer <token de usuario normal>" \
  -H "Content-Type: application/json" -d '{"nombre":"Hackeado"}'
```

Resultado real (token de usuario normal):

```
PATCH /api/rest/personas/1  {"nombre":"Hackeado"}
HTTP/1.1 200

GET /api/rest/personas/1
{ "nombre" : "Hackeado", "apellido" : "Gómez", ... }
```

**Impacto.** Cualquier usuario registrado (y, por el hallazgo 1, cualquiera) puede alterar o destruir los datos.

**Corrección.** Los usuarios normales solo pueden hacer `GET` en `/api/**`. `POST`, `PUT`, `PATCH` y `DELETE` requieren `ROLE_ADMIN`.

**Verificación.** La misma petición devuelve 403.

---

## 5. Gestión de errores: 403 vacío y excepciones sin controlar

**Descripción.** Cualquier excepción se redirigía internamente a `/error`, que estaba protegido por `anyRequest().authenticated()`. El cliente recibía siempre un `403` vacío, sin saber qué fallaba. Un token mal formado o caducado lanzaba una excepción no controlada en `JwtAuthFilter`.

**Impacto.** Bajo en seguridad directa, pero dificulta depurar y hace que la API se comporte de forma impredecible ante tokens inválidos.

**Corrección.** `/error` accesible (`permitAll`). `JwtAuthFilter` captura `JwtException` y responde `401`. El login devuelve `401` con credenciales incorrectas. Además, el objeto de autenticación ya no guarda la contraseña.

**Verificación.** `Authorization: Bearer esto.no.esuntoken` devuelve 401.

---

## 6. Credenciales por defecto (`admin`/`admin`): informativo, por diseño

**Descripción.** El README indicaba `admin` / `admin` como credenciales de acceso, y `data.sql` incluye los usuarios de ejemplo con sus hashes.

**Contexto.** Era intencionado: es un proyecto de prueba con una base de datos H2 en memoria, y las credenciales servían para entrar rápido en local. En este contexto no es un fallo.

**Recomendación.** En un despliegue real no deben existir credenciales por defecto ni usuarios de prueba cargados en la base de datos. He retirado las credenciales del README y he dejado claro que `data.sql` es solo para desarrollo.

---

## 7. Nombres de usuario duplicados → bloquear el login de otra cuenta

**Descripción.** La tabla `users` no impide nombres repetidos y el registro no comprobaba si el usuario ya existía. `findByUsername` devuelve un `Optional`, así que con dos filas iguales lanza una excepción y **el login de ese usuario deja de funcionar**.

**Cómo lo encontré.** Al ejecutar las pruebas dos veces seguidas sin reiniciar la API, los usuarios `pepe2` y `hacker` quedaron duplicados y ninguno de los dos podía iniciar sesión (la API respondía 403 vacío por el hallazgo 5).

**Impacto.** Un atacante puede registrarse con el nombre de cualquier usuario existente (por ejemplo `adrian`) y dejarlo sin poder entrar: denegación de servicio sobre cuentas concretas.

**Corrección.** El registro comprueba si el usuario existe y responde `409 Username already exists`. Mejora pendiente: añadir también una restricción `UNIQUE` en base de datos para evitar condiciones de carrera.

**Verificación.** Un segundo registro con el mismo nombre devuelve 409 y el usuario original sigue pudiendo iniciar sesión.

---

## Fuera de alcance / notas

- **CSRF desactivado:** es correcto en esta API, que es stateless y se autentica con un token Bearer en la cabecera, no con cookies.
- **Token en `localStorage` (Angular):** si existiera un XSS, el token se podría robar. Es aceptable para un proyecto de aprendizaje; en producción valoraría cookies `HttpOnly`.
- **Error al crear personas (409):** `data.sql` inserta personas con ids fijos (1-5) pero la secuencia de la tabla empieza en 1, así que el siguiente `INSERT` choca con un id existente. Es un fallo funcional, no de seguridad.
- **Consola H2 activada:** útil en desarrollo; debe desactivarse fuera de local.
- **El guard de Angular** solo comprueba la caducidad del token, no su firma. Es correcto: la seguridad real la aplica el backend; el guard solo mejora la experiencia de usuario.

## Cómo reproducirlo

```bash
# Versión vulnerable
git checkout v1-vulnerable
cd test/reunion && ./mvnw spring-boot:run
# en otra terminal, desde la raíz del repo:
./poc/poc.sh | tee poc/resultado-v1.txt

# Versión corregida
git checkout main
export JWT_SECRET=$(openssl rand -base64 32)
cd test/reunion && ./mvnw clean spring-boot:run
# en otra terminal:
./poc/poc.sh | tee poc/resultado-main.txt
```
