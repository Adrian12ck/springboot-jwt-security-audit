# Auditoría de seguridad: API Spring Boot + JWT

Auditoría de mi propia API de gestión de reuniones (Spring Boot 3.4, Spring Security, JWT con jjwt 0.12, H2), que desarrollé como primer proyecto full stack con Angular.

He atacado la API como lo haría un atacante externo, he documentado cada fallo con una prueba de concepto reproducible y lo he corregido.

- **Versión vulnerable:** etiqueta [`v1-vulnerable`](../../tree/v1-vulnerable)
- **Versión corregida:** rama `main`
- **Pruebas de concepto:** [`poc/poc.sh`](poc/poc.sh) y [`poc/forge_jwt.py`](poc/forge_jwt.py)

## Resumen

Encontré **6 problemas de seguridad, 3 de ellos críticos**. Cualquier persona sin cuenta podía convertirse en administrador de tres formas distintas: registrándose con el rol de admin, sobrescribiendo la cuenta del admin o falsificando un token. Todos los fallos críticos y altos están corregidos en `main`.

| # | Vulnerabilidad | Categoría (OWASP) | Gravedad | Estado |
|---|----------------|-------------------|----------|--------|
| 1 | Asignación masiva en el registro: escalada a admin y toma de la cuenta del admin | API3:2023 Broken Object Property Level Authorization | Crítica | Corregida |
| 2 | Secreto JWT en el código fuente público: falsificación de tokens | A02:2021 Cryptographic Failures | Crítica | Corregida |
| 3 | Repositorio de usuarios expuesto por Spring Data REST (hashes y cambio de rol) | API1:2023 Broken Object Level Authorization / A01:2021 | Crítica | Corregida |
| 4 | Un usuario normal puede crear, modificar y borrar todos los datos | API5:2023 Broken Function Level Authorization | Alta | Corregida |
| 5 | Errores ocultos tras un 403 vacío; token inválido sin controlar | A05:2021 Security Misconfiguration | Baja | Corregida |
| 6 | Credenciales por defecto publicadas en el README (`admin`/`admin`) | A07:2021 Identification and Authentication Failures | Media | Corregida (README) |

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

<!-- Pega aquí la salida real de tu ejecución (de poc/resultado-v1.txt) o una captura -->

**Prueba de concepto (1b: tomar la cuenta del admin).** Enviando el `id` del administrador (2001), JPA no crea un usuario nuevo: hace un `merge` y **sobrescribe la cuenta del admin** con la contraseña del atacante.

```bash
curl -i -X POST http://localhost:8080/auth/addNewUser \
  -H "Content-Type: application/json" \
  -d '{"id":2001,"username":"admin","password":"tomada123","email":"x@test.com","roles":"ROLE_ADMIN"}'
```

<!-- Pega aquí la salida real: el login como admin/tomada123 devuelve un token -->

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

<!-- Pega aquí la salida real -->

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

<!-- Pega aquí la salida real: lista de usuarios con email, rol y hash BCrypt de la contraseña -->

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

<!-- Pega aquí la salida real -->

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

## 6. Credenciales por defecto publicadas

**Descripción.** El README indicaba `admin` / `admin` como credenciales, y `data.sql` incluye los hashes de los usuarios de ejemplo.

**Corrección.** Eliminadas las credenciales del README. Los usuarios de `data.sql` son solo datos de prueba para desarrollo local con H2 en memoria. En un despliegue real no deben cargarse.

---

## Fuera de alcance / notas

- **CSRF desactivado:** es correcto en esta API, que es stateless y se autentica con un token Bearer en la cabecera, no con cookies.
- **Token en `localStorage` (Angular):** si existiera un XSS, el token se podría robar. Es aceptable para un proyecto de aprendizaje; en producción valoraría cookies `HttpOnly`.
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
