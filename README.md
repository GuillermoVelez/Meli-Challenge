# IDS — Intrusion Detection System | MeLi Challenge

API de detección de intrusiones en tiempo real construida como desafío técnico para Mercado Libre. Recibe lotes de registros de tráfico de red, los analiza a través de un pipeline de cinco agentes especializados (calidad de datos, detección ML, decisión IoC, narrativa LLM y persistencia) y devuelve una decisión por registro: **BLOCK**, **ALERT** o **MONITOR**, con técnicas MITRE ATT&CK y narrativa generada en español.

---

## Dataset

Se usa el dataset [Cybersecurity Intrusion Detection](https://www.kaggle.com/datasets/dnkumars/cybersecurity-intrusion-detection-dataset/data) de Kaggle como base de entrenamiento y prueba. Cada registro representa una sesión de red capturada, con 9 features de entrada y 1 target binario.

| Feature | Tipo | Descripción |
|---|---|---|
| `network_packet_size` | int | Tamaño del paquete en bytes (0–65535) |
| `protocol_type` | str | Protocolo: TCP, UDP, ICMP, HTTP, HTTPS, FTP, SSH |
| `login_attempts` | int | Intentos de autenticación en la sesión |
| `session_duration` | float | Duración de la sesión en segundos |
| `encryption_used` | str / null | Algoritmo de cifrado utilizado o null si no hay |
| `ip_reputation_score` | float | Score de reputación de la IP (0.0 = maliciosa, 1.0 = confiable) |
| `failed_logins` | int | Intentos de login fallidos |
| `browser_type` | str | User-Agent del cliente |
| `unusual_time_access` | int | 1 si el acceso es fuera de horario laboral, 0 si no |

**Target:** `attack_detected` (0 = tráfico normal, 1 = intrusión).

El dataset es representativo del problema porque incluye tráfico mixto con patrones de ataque reales (brute force, exfiltración, tunneling ICMP, credential stuffing) capturados en entornos de red reales. El sistema puede recibir logs en vivo en exactamente el mismo formato — la API acepta cualquier fuente que mapee a estos 9 campos.

---

## El modelo de detección

El sistema combina dos modelos entrenados sobre el dataset de Kaggle:

**XGBoost** (clasificador supervisado) — aprende patrones de ataque a partir de ejemplos etiquetados. Devuelve una probabilidad de ataque entre 0 y 1. Si la probabilidad es ≥ 0.6 decide solo como ataque; si es < 0.4 descarta como tráfico normal.

**Isolation Forest** (detector no supervisado) — aprende cómo se ve el tráfico normal y detecta cualquier desvío significativo, independientemente de si vio ese tipo de ataque antes. Se activa como segunda opinión cuando XGBoost queda en la zona de duda (0.4–0.6).

Ambos modelos están serializados como pipelines de scikit-learn (`.pkl`) que incluyen el preprocesamiento de features. Los detalles completos del entrenamiento, métricas y análisis exploratorio están en `modelo/Modelo.ipynb`.

---

## Marco de amenazas: MITRE ATT&CK + Cyber Kill Chain

**MITRE ATT&CK** es un catálogo de tácticas y técnicas reales documentadas en ataques contra sistemas productivos. Cada técnica tiene un ID único (ej. T1110 = Brute Force) y está agrupada en tácticas más amplias (Reconnaissance, Exploitation, etc.). En este sistema se usa para etiquetar qué técnica específica está siendo detectada en cada registro.

**Cyber Kill Chain** es un modelo lineal de Lockheed Martin que describe las etapas de un ataque: Reconnaissance → Weaponization → Delivery → Exploitation → Actions on Objectives. En este sistema se usa para indicar en qué fase del ataque está el indicador detectado.

Usados juntos, permiten que una alerta diga no solo "esto es sospechoso" sino "esto parece Credential Stuffing (T1110.004) en fase de Explotación" — información accionable para el equipo de seguridad.

### Indicadores de Compromiso (IoC)

Un **IoC (Indicator of Compromise)** es una condición observable y determinística en los datos de tráfico que señala actividad potencialmente maliciosa. A diferencia de la predicción del modelo (que es probabilística), un IoC es una regla concreta: si se cumple la condición, hay un indicador presente. La fortaleza del sistema viene de combinar ambos enfoques.

### Origen de los thresholds

Los thresholds se derivaron del análisis estadístico del dataset en `modelo/Modelo.ipynb`. El criterio para cada tipo fue:

- **`network_packet_size > 830`** — valor p95 de la distribución. El 95% de las sesiones normales genera paquetes menores a 830 bytes. Por encima, el volumen es estadísticamente atípico y consistente con transferencia masiva de datos hacia el exterior.

- **`login_attempts > 5`** — valor p75. Tres cuartos de los usuarios legítimos no superan 5 intentos de login en una sesión. Superar ese valor es consistente con enumeración automatizada de cuentas.

- **`session_duration > 2312s` y `< 43s`** — p95 y p05 respectivamente. Sesiones más largas que 2312 segundos (~38 minutos) son indicadoras de conexiones Command & Control persistentes. Sesiones de menos de 43 segundos con múltiples intentos de login son consistentes con scanning automatizado.

- **`failed_logins > 3`** — corresponde al p75 del dataset completo. El notebook (paso 5.4b) realizó un threshold sweep sobre el rango completo de la variable calculando precision, recall y F1 a cada valor posible: el threshold 3 queda cerca del punto donde F1 se maximiza, lo que lo justifica estadísticamente como punto de corte óptimo entre sensibilidad y especificidad.

- **`ip_reputation_score < 0.30`** — el p25 del dataset es 0.192. El threshold de 0.30 fue elegido como valor conservador por encima del p25 para mejorar el recall (capturar más ataques reales) a costa de una leve reducción en precision. El threshold sweep del paso 5.4b confirma que 0.30 está en la región de F1 alto para esta variable.

- **`unusual_time_access == 1`** — variable binaria. El análisis de proporciones del paso 4.2 (countplot + barplot condicional) muestra una diferencia significativa en la tasa de ataques entre sesiones con `unusual_time_access=0` y `unusual_time_access=1`. Al ser binaria no hay threshold que calcular: la condición ya es la propia regla.

- **Thresholds categóricos** (`encryption_used == null`, `protocol_type == ICMP`, `browser_type == Unknown`) — derivados del análisis de distribución condicional del paso 4.3 (countplot por clase y proporción de ataques por valor). El crosstab del paso 4.4 confirma que estas condiciones aparecen de forma desproporcionada en sesiones maliciosas respecto a las normales.

### Reglas IoC implementadas

| Regla | Threshold | Kill Chain Stage | MITRE ID | Técnica |
|---|---|---|---|---|
| `brute_force` | `failed_logins > 3` | Exploitation | T1110 | Brute Force |
| `unencrypted_traffic` | `encryption_used` es nulo | Delivery / C&C | T1048.003 | Exfiltration Over Unencrypted Protocol |
| `exfiltration` | `network_packet_size > 830` (p95) | Actions on Objectives | T1030 | Data Transfer Size Limits |
| `protocol_abuse` | `protocol_type == ICMP` AND `packet_size > 830` | C&C / Delivery | T1095 | Non-Application Layer Protocol |
| `reconnaissance` | `login_attempts > 5` (p75) | Reconnaissance | T1087 | Account Discovery |
| `session_hijacking` | `session_duration > 2312s` (p95) OR `< 43s` (p05) | C&C / Persistence | T1071 | Application Layer Protocol |
| `ip_spoofing` | `ip_reputation_score < 0.30` | Reconnaissance / Delivery | T1584.005 | Botnet |
| `user_agent_spoofing` | `browser_type == "Unknown"` | Delivery / Weaponization | T1036.012 | Browser Fingerprint |
| `temporal_anomaly` | `unusual_time_access == 1` | Actions on Objectives | T1078 | Valid Accounts |
| `credential_attack` | `failed_logins > 3` AND `login_attempts > 5` AND `ip_reputation < 0.30` | Exploitation | T1110.004 | Credential Stuffing |
| `data_exfiltration` | `packet_size > 830` AND `encryption == null` AND `session > 2312s` | Actions on Objectives | T1048.003 | Exfiltration Over Unencrypted Protocol |

---

## Instalación

### Requisitos previos

Antes de empezar necesitás tener dos cosas:

**1. Docker Desktop**

Incluye Docker Engine y Docker Compose. Descargalo e instalalo desde [docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop/).

- **macOS / Windows**: instalador gráfico estándar, siguiente → siguiente → instalar.
- **Linux / WSL**: seguí las instrucciones de la sección correspondiente más abajo.

**2. API key de OpenAI**

El sistema la usa para generar narrativas en español para los eventos BLOCK. Es un servicio **de pago** — requiere método de pago registrado, aunque el costo es mínimo (~$0.00015 por request con gpt-4o-mini).

Cómo obtenerla:
1. Crear cuenta en [platform.openai.com](https://platform.openai.com)
2. Ir a **Settings → API Keys → Create new secret key**
3. Copiar la key (empieza con `sk-proj-...`) — solo se muestra una vez
4. Cargar crédito en **Settings → Billing**

---

### Paso 1 — Instalar Docker

**macOS**

Descargar Docker Desktop desde [docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop/) (elegir el instalador para Apple Silicon o Intel según tu Mac) y arrastrarlo a la carpeta Aplicaciones. Abrirlo y esperar a que el ícono de la ballena en la barra de menú quede estático — eso indica que está corriendo. Docker Compose ya viene incluido.

**Windows**

Descargar Docker Desktop desde [docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop/) (elegir el instalador para Windows). Requiere Windows 10/11. Durante la instalación activa WSL2 automáticamente si no está habilitado. Docker Compose ya viene incluido.

> **Nota Windows:** al crear los archivos `.env` con el Bloc de Notas, verificar que el archivo se llame exactamente `.env` y no `.env.txt`. Windows oculta las extensiones por defecto — conviene usar VS Code para crearlos.

**Ubuntu (o WSL con Ubuntu)**

En Ubuntu no existe Docker Desktop. Se instala Docker Engine directamente:

```bash
# 1. Agregar el repositorio oficial de Docker
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
  https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# 2. Instalar Docker Engine
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io

# 3. Agregar tu usuario al grupo docker (para no necesitar sudo)
sudo usermod -aG docker $USER

# 4. Cerrar y reabrir la terminal, luego verificar
docker run hello-world
```

Instalar Docker Compose (si no viene incluido):
```bash
mkdir -p ~/.local/bin
curl -SL "https://github.com/docker/compose/releases/download/v2.24.7/docker-compose-linux-x86_64" \
  -o ~/.local/bin/docker-compose
chmod +x ~/.local/bin/docker-compose
# Verificar
~/.local/bin/docker-compose --version
```

---

### Paso 2 — Clonar el repositorio

En todos los sistemas operativos:

```bash
git clone <repo-url>
cd meli_challenge
```

---

### Paso 3 — Crear los archivos de variables de entorno

Estos archivos **no están en el repositorio** porque contienen credenciales. Hay que crearlos manualmente dentro de la carpeta `ids/`.

Crear el archivo `ids/.env` con este contenido (reemplazar `sk-proj-...` con tu key real):

```env
MODELS_PATH=/app/modelo/artefactos
ARTIFACTS_PATH=/app/modelo/artefactos
OPENAI_API_KEY=sk-proj-...
DATABASE_URL=postgresql+asyncpg://ids_user:ids_pass@db:5432/ids_db
```

Crear el archivo `ids/.env.db` con este contenido (podés cambiar las contraseñas por las que quieras):

```env
POSTGRES_USER=ids_user
POSTGRES_PASSWORD=ids_pass
POSTGRES_DB=ids_db
PGADMIN_DEFAULT_EMAIL=admin@ejemplo.com
PGADMIN_DEFAULT_PASSWORD=tu_password
```

Opcionalmente, crear `ids/.env.local` solo si vas a correr la API fuera de Docker (desarrollo local):

```env
MODELS_PATH=../modelo/artefactos
ARTIFACTS_PATH=../modelo/artefactos
OPENAI_API_KEY=sk-proj-...
DATABASE_URL=postgresql+asyncpg://ids_user:ids_pass@localhost:5432/ids_db
```

---

### Paso 4 — Levantar los servicios

Desde la carpeta `meli_challenge/`:

```bash
docker compose up --build
```

En Linux si Docker Compose está instalado como binario standalone:
```bash
~/.local/bin/docker-compose up --build
```

El primer `--build` tarda varios minutos porque descarga las imágenes base y compila la imagen de la API. Las siguientes veces sin `--build` arranca en segundos.

Lo que vas a ver en la terminal mientras levanta:
- `db` descarga la imagen de TimescaleDB (~100MB)
- `pgadmin` descarga la imagen (~300MB)
- La imagen de la API se construye instalando las dependencias Python
- Una vez que `db` pasa el healthcheck, la API arranca y crea las tablas

---

### Paso 5 — Verificar que todo está corriendo

```bash
docker compose ps
```

Los tres servicios deben aparecer como `Up` o `Up (healthy)`:

```
NAME                  STATUS
meli_challenge-db-1       Up (healthy)
meli_challenge-api-1      Up
meli_challenge-pgadmin-1  Up
```

Si algún servicio aparece como `Exited`, ver los logs para entender qué pasó:

```bash
docker compose logs api      # logs de la API
docker compose logs db       # logs de la base de datos
```

---

### Paso 6 — Acceder a los servicios

| Servicio | URL | Para qué |
|---|---|---|
| API — Swagger | http://localhost:8000/docs | Documentación interactiva y prueba de endpoints |
| pgAdmin | http://localhost:5050 | Administrador visual de la base de datos |

**pgAdmin** no forma parte del flujo de la API. Se incluye en el compose como herramienta de administración visual de TimescaleDB — permite explorar tablas, ejecutar queries SQL y verificar los registros guardados por el Agente 5 sin necesidad de un cliente de línea de comandos.

Para conectar pgAdmin a la base de datos la primera vez:
1. Abrir http://localhost:5050 e ingresar con las credenciales de `ids/.env.db`
2. Click derecho en **Servers → Register → Server**
3. En la pestaña **General**: darle un nombre (ej. `IDS Database`)
4. En la pestaña **Connection**:
   - Host: `db`
   - Port: `5432`
   - Database: `ids_db`
   - Username: el valor de `POSTGRES_USER`
   - Password: el valor de `POSTGRES_PASSWORD`
5. Click **Save**

---

## Arquitectura de la API

### Stack

| Componente | Tecnología | Por qué |
|---|---|---|
| Framework API | FastAPI | Soporte nativo async, validación Pydantic, Swagger automático |
| Orquestador | LangGraph | Grafo de estados que permite flujo condicional entre agentes |
| Base de datos | TimescaleDB | PostgreSQL con extensiones time-series, ideal para logs de seguridad con queries por rango de tiempo |
| LLM | OpenAI gpt-4o-mini | Narrativas técnicas en español, bajo costo, latencia aceptable |
| Contenedores | Docker Compose | Tres servicios aislados con red interna y volúmenes persistentes |
| Admin DB | pgAdmin | UI de administración para explorar y consultar TimescaleDB |

### Prácticas de diseño aplicadas

- **SOLID**: cada agente tiene una sola responsabilidad; la lógica vive en servicios, los agentes son envoltorios de 14 líneas; el orquestador no conoce implementaciones
- **Separación agentes/servicios**: `agents/` contiene solo coordinación, `services/` contiene toda la lógica de negocio — testeable sin LangGraph
- **Variables centralizadas**: `core/config.py` es el único punto de lectura de variables de entorno; ningún otro archivo usa `os.getenv()` directamente
- **LLM solo para BLOCK**: ALERT y MONITOR usan plantillas de texto (~20ms); solo los bloqueos reales pagan el costo del LLM (~2.5s)
- **Persistencia síncrona**: SQLAlchemy sync + psycopg2 en el thread pool de FastAPI — más simple y sin conflictos de event loops

---

## El grafo de agentes (LangGraph)

```
                   ┌─────────────────────────────┐
                   │       POST /analyze          │
                   │       logs: list[dict]       │
                   └──────────────┬──────────────┘
                                  │
                                  ▼
              ┌───────────────────────────────────────┐
              │        AGENTE 1 — Calidad              │
              │        DataQualityAgent                │
              │                                       │
              │  ✓ Campos críticos ausentes/fuera rango│
              │    → datos_sospechosos = True          │
              │    → suspicious_notes con campos       │
              │  ✓ Campos no críticos → imputa         │
              │    → imputed_fields con campos         │
              └───────────────────┬───────────────────┘
                                  │ state["logs_clean"]
                                  ▼
              ┌───────────────────────────────────────┐
              │        AGENTE 2 — Detección            │
              │        DetectionAgent                  │
              │                                       │
              │  si datos_sospechosos:                 │
              │    → detection_source = "calidad_datos"│
              │    → is_attack = True, confidence = 1.0│
              │  si no:                                │
              │    XGBoost → xgb_probability           │
              │    ≥ 0.6 → ataque (solo XGBoost)       │
              │    0.4–0.6 → Isolation Forest (ensemble)│
              │    < 0.4 → no ataque (solo XGBoost)    │
              └───────────────────┬───────────────────┘
                                  │ state["logs_detected"]
                                  ▼
              ┌───────────────────────────────────────┐
              │        AGENTE 3 — Decisión             │
              │        DecisionAgent                   │
              │                                       │
              │  si detection_source="calidad_datos":  │
              │    → BLOCK inmediato, blocked_by_quality│
              │  si no: evalúa 11 reglas IoC           │
              │    is_attack=T + ioc ≥ 3 → BLOCK       │
              │    is_attack=T + ioc 1-2 + conf≥0.7   │
              │                         → BLOCK       │
              │    is_attack=T + ioc 0  → ALERT        │
              │    is_attack=F + ioc ≥ 2 → ALERT       │
              │    resto                → MONITOR      │
              └───────────────────┬───────────────────┘
                                  │ state["logs_final"]
                                  ▼
              ┌───────────────────────────────────────┐
              │        AGENTE 4 — Reporte              │
              │        ReportAgent                     │
              │                                       │
              │  BLOCK sin calidad_datos               │
              │    → LLM gpt-4o-mini (paralelo)        │
              │    → narrative_source = "llm"          │
              │  ALERT / MONITOR / blocked_by_quality  │
              │    → plantilla local (~0ms)            │
              │    → narrative_source = "template"     │
              │  Siempre: mitre_summary con attck_ids  │
              └───────────────────┬───────────────────┘
                                  │ state["logs_report"]
                                  ▼
              ┌───────────────────────────────────────┐
              │        AGENTE 5 — Persistencia         │
              │        PersistenceAgent                │
              │                                       │
              │  SQLAlchemy sync + psycopg2            │
              │  → intrusion_logs (1 fila por registro)│
              │  → batch_summary (1 fila por request)  │
              │  Si DB no disponible: falla sin crash  │
              └───────────────────┬───────────────────┘
                                  │
                                  ▼
                   ┌─────────────────────────────┐
                   │       AnalyzeResponse        │
                   │  threat_detected: bool       │
                   │  anomalies_found: int        │
                   │  decisions[]: action,        │
                   │    confidence, mitre,        │
                   │    narrative, kill_chain      │
                   └─────────────────────────────┘
```

### Por qué LangGraph y no una cadena lineal

LangGraph modela el pipeline como un **grafo de estados** donde cada nodo recibe el estado completo, lo enriquece, y lo pasa al siguiente. Esto permite:

- **Estado compartido acumulativo**: el Agente 4 puede leer `suspicious_notes` que escribió el Agente 1 cinco pasos antes, sin que ningún agente intermedio tenga que propagarlo manualmente
- **Extensibilidad**: agregar un Agente 6 (geolocalización, correlación de IPs, etc.) es agregar un nodo y una arista en el grafo — sin tocar los agentes existentes
- **Observabilidad**: LangGraph puede serializar el estado completo en cada paso, lo que facilita el debugging y la auditoría

Una cadena lineal `agent1(agent2(agent3(...)))` crea acoplamiento fuerte entre agentes y hace imposible la introspección intermedia.

---

## Tests y carga

El directorio `tests/` contiene `insert_1000.py`, un script de carga que inserta 1000 registros a través de la API en batches de 50.

**Distribución:**
- **800 registros** tomados aleatoriamente del dataset real de entrenamiento (`cybersecurity_intrusion_data.csv`)
- **100 registros sintéticos normales** — tráfico de oficina con valores dentro de rangos esperados
- **100 registros sintéticos anómalos** — distribuidos entre 11 tipos que cubren todos los escenarios del pipeline: campos críticos nulos, valores fuera de rango, ataque masivo con todas las reglas IoC, brute force, exfiltración de datos, session hijacking por sesión corta/larga, protocol abuse (ICMP), IP spoofing, user agent spoofing y zona de duda del ensemble

```bash
# Desde la raíz del proyecto
python tests/insert_1000.py

# Contra una URL diferente
python tests/insert_1000.py --url http://localhost:8000/analyze
```

Al terminar imprime el resumen de BLOCK/ALERT/MONITOR y dos queries de verificación para ejecutar en pgAdmin.

---

## Oportunidades de Mejora

- **Reglas IoC dinámicas con RAG + MITRE ATT&CK** — Las 11 reglas IoC están hardcodeadas con thresholds fijos del EDA. Usar `mitreattack-python` para cargar el catálogo oficial y búsqueda vectorial (RAG) para mapear cada log a las técnicas más relevantes en runtime; más determinista y barato que delegar ese mapeo al LLM.

- **Poblar MITRE/Kill Chain en ALERT sin IoC** — Cuando XGBoost detecta ataque pero no dispara IoCs, `attck_id`, `attck_tecnica` y `kill_chain_stage` quedan null en TimescaleDB. Aplicar búsqueda vectorial sobre MITRE usando los feature importances de XGBoost como query para poblar esas columnas igualmente.

- **Reducción de falsos positivos en XGBoost** — El modelo genera falsos positivos que llegan como ALERT sin respaldo de IoCs, evidenciado por registros con `attck_id` null. Calibración con Platt Scaling, ajuste de threshold por curva precision-recall y feedback loop para reentrenar con los casos corregidos.


---

## Screenshots


### Swagger /docs con endpoints disponibles
![Swagger /docs con endpoints disponibles](screenshots/swagger_docs.png)

### BLOCK en Postman — narrativa LLM y técnicas MITRE
![Request BLOCK en Postman — narrativa LLM y técnicas MITRE](screenshots/postman_block_request.png)

### Response BLOCK en Postman — Campos Invalidos
![Response BLOCK en Postman — Campos Invalidos](screenshots/postman_block_response.png)

### Request MONITOR en Postman — tráfico normal
![Request MONITOR en Postman — tráfico normal](screenshots/postman_monitor_request.png)

### pgAdmin — tabla intrusion_logs con registros persistidos
![pgAdmin — tabla intrusion_logs con registros persistidos](screenshots/pgadmin_intrusion_logs.png)

### docker compose up — los tres servicios healthy
![docker compose up — los tres servicios healthy](screenshots/docker_compose_healthy.png)
