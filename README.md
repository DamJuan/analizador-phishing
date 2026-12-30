# 🛡️ Analizador de Phishing (`analizador-phishing`)

Práctica individual de ciberseguridad (entrega: **31 de enero de 2027**). Aplicación web en **Python + Streamlit** diseñada para analizar correos electrónicos sospechosos, calcular una puntuación de riesgo de **0 a 100** (`Bajo`, `Medio`, `Alto`), explicar los motivos detectados y ofrecer una recomendación práctica al usuario.

---

## 1. Descripción y arquitectura en dos capas

El proyecto separa el análisis técnico de la generación de recomendaciones en **dos capas independientes**:

1. **Capa 1 — Motor heurístico determinista (`analizador.py`)**:
   Evalúa señales reproducibles sin depender de servicios externos:
   - **Lenguaje de urgencia o presión**: detecta expresiones como *"urgente"*, *"cuenta suspendida"*, *"último aviso"*, *"en las próximas 24 horas"*, etc.
   - **Direcciones IP en URLs**: identifica enlaces que apuntan directamente a una IP en lugar de un nombre de dominio.
   - **Enlaces acortados o sospechosos**: detecta acortadores conocidos (`bit.ly`, `tinyurl.com`, `t.co`, etc.), uso de `http://` sin cifrado, carácter `@` en la URL, extensiones frecuentes en campañas de fraude (`.xyz`, `.click`, `.top`, etc.) y exceso de subdominios.
   - **Suplantación de marca / typosquatting**: detecta dominios que imitan marcas conocidas mediante sustituciones visuales (`0` por `o`, `1` por `l`, `rn` por `m`), similitud de texto o inclusión de la marca en dominios no oficiales (por ejemplo, `login.bbva.es.ejemplo.com`).
   - **Desajuste entre remitente y enlace**: detecta técnicas de *spear phishing* donde el enlace incrusta el dominio del remitente como subdominio falso (por ejemplo, remitente `rrhh@portal-empleados.es` con enlace `sso.portal-empleados.es.identidad-rrhh.com`).

2. **Capa 2 — Recomendación con IA y respaldo local (`ia_helper.py`)**:
   - Si hay una clave configurada en `.env`, solicita a una API de IA una recomendación breve en español adaptada a los motivos detectados.
   - **Fallback local garantizado**: si no existe clave de API, no hay conexión o la petición falla, la aplicación **no se detiene** y devuelve automáticamente un consejo práctico generado en local, indicando en la interfaz (`app.py`) si la respuesta procede de la **API de IA** o del **respaldo local**.

---

## 2. Estructura del proyecto

```text
analizador-phishing/
├── analizador.py              # Motor heurístico de detección y puntuación (0-100)
├── app.py                     # Interfaz web en Streamlit (texto, .txt, colores y barra)
├── ia_helper.py               # Capa opcional de IA con respaldo local automático
├── requirements.txt           # Dependencias del proyecto (streamlit>=1.38.0)
├── .env.example               # Plantilla de variables de entorno (sin claves reales)
├── .gitignore                 # Exclusiones de Git (.env, entornos virtuales, caché)
├── README.md                  # Documentación del proyecto
├── ejemplos/                  # Correos de prueba seguros en texto plano
│   ├── correo_falso_banco.txt
│   ├── correo_falso_paqueteria.txt
│   ├── correo_falso_paypal_ip.txt
│   ├── correo_legitimo.txt
│   └── correo_legitimo_reunion.txt
└── tests/
    └── test_analizador.py     # Pruebas unitarias sobre ejemplos y casos límite
```

---

## 3. Instalación y ejecución en Windows (PowerShell)

Los siguientes comandos usan `python -m` directamente sobre el entorno virtual `.venv`, por lo que funcionan incluso si PowerShell bloquea `Activate.ps1` por política de ejecución:

```powershell
# 1. Crear el entorno virtual (solo la primera vez)
python -m venv .venv

# 2. Instalar las dependencias
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. Ejecutar la aplicación web en Streamlit
.\.venv\Scripts\python.exe -m streamlit run app.py
```

*(Si ya tienes un entorno virtual llamado `env` en lugar de `.venv`, sustituye `.venv` por `env` en las rutas anteriores.)*

---

## 4. Configuración de `.env` (opcional)

La herramienta funciona completamente sin configurar ninguna API. Si quieres activar las recomendaciones generadas por IA:

1. Copia `.env.example` como `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Rellena `OPENAI_API_KEY` (y opcionalmente `IA_API_URL` o `IA_MODEL`) dentro de `.env`.

> **Importante:** Nunca subas el archivo `.env` ni tus claves privadas al repositorio. `.gitignore` ya lo excluye por defecto para evitar filtraciones de secretos.

---

## 5. Casos de prueba y limitaciones conocidas

### Correos de prueba incluidos y tests automáticos
En `ejemplos/` hay **3 correos de phishing** (con URLs ficticias e IPs de documentación seguras) y **2 correos legítimos** para probar tanto la interfaz web (subiendo el `.txt` o pegando su contenido) como la batería de pruebas:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### Limitaciones conocidas del enfoque heurístico
Al tratarse de un analizador estático basado en reglas sobre el texto, el remitente y las URLs visibles, existen escenarios que requieren precaución o verificación adicional:
- **Spear phishing muy dirigido sin marcas conocidas**: si un atacante usa un dominio neutro recién registrado y sin lenguaje de urgencia ni coincidencia con el dominio del remitente, la puntuación puede quedar baja.
- **BEC (Business Email Compromise) con cambio de IBAN**: fraudes sin enlaces ni urgencia explícita (por ejemplo, un supuesto proveedor que pide cambiar la cuenta bancaria de una factura) no activan reglas de URLs o suplantación de marca.
- **Redirecciones abiertas en parámetros**: un enlace en un dominio legítimo con parámetros de redirección (`https://dominio-real.com/redirect?url=https://sitio-malicioso.xyz`) puede no reflejar el destino final en el dominio principal.
- **Typosquatting sutil**: variaciones de un solo carácter poco evidentes o dominios homógrafos Unicode (IDN) pueden quedar por debajo del umbral de similitud.
- **Falsos positivos en correos legítimos**: boletines comerciales con acortadores (`bit.ly`), avisos reales con tono urgente o enlaces corporativos con muchos subdominios pueden sumar puntos de riesgo sin ser maliciosos.

---

## 6. Aviso de uso educativo y defensivo

Este proyecto tiene un propósito **estrictamente educativo y defensivo** para el análisis de correos electrónicos dentro de una práctica académica. Todos los ejemplos incluidos en `ejemplos/` utilizan dominios ficticios e IPs reservadas para documentación, y la herramienta no realiza ataques, escaneos activos ni conexiones a los enlaces analizados.
