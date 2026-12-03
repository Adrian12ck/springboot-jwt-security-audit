# 🛠️ Proyecto de Reuniones y Personas con Spring Boot + Angular + JWT

> 🔐 **Auditoría de seguridad:** encontré, exploté y corregí **7 vulnerabilidades** en esta API (escalada a admin por asignación masiva, falsificación de JWT, fuga de hashes vía Spring Data REST…).
> **Informe completo en [AUDIT.md](AUDIT.md).** La versión vulnerable está en la etiqueta [`v1-vulnerable`](../../tree/v1-vulnerable) y las pruebas de concepto en [`poc/`](poc/).

Este es un proyecto fullstack que gestiona reuniones y personas utilizando **Spring Boot** en el backend, **Angular** en el frontend y autenticación con **JWT**. Incluye una API REST funcional (probada con Postman y curl) y una interfaz web en Angular que todavía está en desarrollo.

## 🚀 Tecnologías Utilizadas

### 🔙 Backend
- **Java 17+**
- **Spring Boot 3**
- **Spring Security con JWT** (jjwt)
- **Spring Data JPA** y **Spring Data REST**
- **H2 Database (en memoria)**

### 🔝 Frontend
- **Angular 17+**
- **HttpClient**
- **JWT para autenticación**

## ⚙️ Instalación y Ejecución

1. **Clona el repositorio**
   ```bash
   git clone https://github.com/Adrian12ck/springboot-jwt-security-audit.git
   cd springboot-jwt-security-audit
   ```

2. **Define el secreto del JWT** (obligatorio: la aplicación no arranca sin él)
   ```bash
   export JWT_SECRET=$(openssl rand -base64 32)
   ```

3. **Arranca el backend**
   ```bash
   cd test/reunion
   ./mvnw spring-boot:run
   ```

4. **Levanta Angular** (en otra terminal)
   ```bash
   cd AngularReuniones
   npm install
   ng serve
   ```

5. **Accede a la aplicación**
   - Interfaz web: [http://localhost:4200](http://localhost:4200)
   - API REST: [http://localhost:8080/api/rest](http://localhost:8080/api/rest)
   - Crea tu usuario con `POST /auth/addNewUser` y obtén el token con `POST /auth/login`.

## 🔐 Autenticación y roles
- Registro: `POST /auth/addNewUser` con `username`, `password` y `email`. Todo usuario nuevo recibe el rol `ROLE_USER`.
- Login: `POST /auth/login` devuelve un JWT válido durante 30 minutos.
- El token se incluye en la cabecera de las peticiones:
   ```
   Authorization: Bearer <tu-token-jwt>
   ```
- `ROLE_USER` puede **leer** la API; crear, modificar y borrar requiere `ROLE_ADMIN`.

## 🛠️ Funcionalidades

- Login/Registro con JWT ✔
- **API REST** completa en backend ✔
- Protección de rutas por rol y método HTTP ✔
- **Gestión de personas** (frontend): ✔ Crear, ✔ Listar, ❌ Actualizar y ❌ Eliminar
- **Gestión de reuniones**: asignar personas a reuniones y ver su información

## 📦 Estructura del Proyecto
```
├── AUDIT.md                    # Informe de la auditoría de seguridad
├── poc/                        # Pruebas de concepto (ataques) y resultados
├── AngularReuniones/           # Frontend Angular
│   └── src/app
│       ├── login, reuniones, agregar-reuniones
│       ├── services
│       └── guards
└── test/reunion/               # Backend Spring Boot
    ├── src/main/java/com/adrian/reuniones
    │   ├── config              # Seguridad y JWT
    │   ├── Jwt                 # Filtro de autenticación
    │   ├── controllers
    │   ├── models
    │   ├── data                # Repositorios
    │   └── services
    ├── src/main/resources      # application.yaml, schema.sql, data.sql
    └── pom.xml
```

## 🔧 Base de Datos (solo desarrollo)
H2 en memoria: los datos se reinician en cada arranque. Los usuarios de `data.sql` son datos de prueba para desarrollo local y no deben usarse en un despliegue real.

## 🧑‍💻 Autor
- **[Adrian](https://github.com/Adrian12ck)**

## ⚠️ Licencia
Este proyecto se distribuye bajo la licencia MIT.
