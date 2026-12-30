"""
Interfaz web con Streamlit para el analizador de phishing.

Importa la función principal de analizador.py y la recomendación opcional
de ia_helper.py. Permite analizar un correo pegando su texto o subiendo
un archivo .txt.
"""

import re
import streamlit as st
from analizador import analizar_correo
from ia_helper import obtener_recomendacion_con_origen


# ---------------------------------------------------------------------------
# Configuración básica de la página
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Analizador de Phishing",
    page_icon="🛡️",
    layout="centered",
)

# Título principal y breve explicación para el usuario.
st.title("🛡️ Analizador de Phishing")
st.write(
    "Pega el texto de un correo (o sube un archivo `.txt`) para detectar "
    "señales habituales de phishing y calcular su nivel de riesgo."
)


# ---------------------------------------------------------------------------
# Funciones auxiliares para leer el archivo .txt y extraer el remitente
# ---------------------------------------------------------------------------

def leer_archivo_txt(archivo):
    """Lee un archivo .txt subido en Streamlit intentando UTF-8 y luego Latin-1."""
    contenido_bytes = archivo.getvalue()
    try:
        return contenido_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return contenido_bytes.decode("latin-1", errors="replace")


def extraer_remitente_de_texto(texto):
    """
    Busca una línea que empiece por 'De:' al inicio del correo y devuelve
    su contenido (por ejemplo: 'Soporte <soporte@ejemplo.com>').
    """
    if not texto:
        return ""
    coincidencia = re.search(r"(?im)^\s*de:\s*(.+)$", texto)
    return coincidencia.group(1).strip() if coincidencia else ""


# ---------------------------------------------------------------------------
# Formulario de entrada de datos
# ---------------------------------------------------------------------------

# Opción para cargar el texto desde un archivo .txt.
archivo_subido = st.file_uploader(
    "Subir correo desde un archivo (.txt)",
    type=["txt"],
    help="Si subes un archivo, su contenido se usará como texto del correo.",
)

texto_archivo = leer_archivo_txt(archivo_subido) if archivo_subido is not None else ""
remitente_archivo = extraer_remitente_de_texto(texto_archivo)

# Campo principal para pegar o revisar el cuerpo del correo.
texto_correo = st.text_area(
    "Texto del correo",
    value=texto_archivo,
    height=180,
    placeholder="Pega aquí el contenido del correo electrónico...",
)

# Campos opcionales organizados en dos columnas para mantener la vista limpia.
col1, col2 = st.columns(2)
with col1:
    remitente = st.text_input(
        "Remitente (opcional)",
        value=remitente_archivo,
        placeholder="Ej: soporte@paypa1.com",
    )
with col2:
    url_adicional = st.text_input(
        "URL sospechosa (opcional)",
        placeholder="Ej: http://bit.ly/ejemplo",
    )


# ---------------------------------------------------------------------------
# Botón de análisis y visualización de resultados
# ---------------------------------------------------------------------------

if st.button("Analizar", type="primary"):
    # Si el usuario pegó un correo con línea 'De:' y dejó vacío el campo remitente, lo extraemos.
    remitente_final = remitente.strip() or extraer_remitente_de_texto(texto_correo)

    # Comprobamos que haya al menos algún dato para analizar.
    if not texto_correo.strip() and not remitente_final and not url_adicional.strip():
        st.info("Introduce el texto del correo, un remitente o una URL para analizar.")
    else:
        # 1. Llamamos al motor de análisis de analizador.py.
        resultado = analizar_correo(
            texto=texto_correo,
            remitente=remitente_final or None,
            url=url_adicional.strip() or None,
        )

        puntuacion = resultado["puntuacion"]
        nivel = resultado["nivel"]
        motivos = resultado["motivos"]

        st.divider()
        st.subheader("Resultado del análisis")

        # 2. Mostramos el nivel de riesgo con color: verde (Bajo), naranja (Medio) o rojo (Alto).
        mensaje_nivel = f"Nivel de riesgo: **{nivel}** ({puntuacion}/100)"
        if nivel == "Bajo":
            st.success(mensaje_nivel)
        elif nivel == "Medio":
            st.warning(mensaje_nivel)
        else:
            st.error(mensaje_nivel)

        # 3. Barra de progreso proporcional a la puntuación (de 0.0 a 1.0).
        st.progress(puntuacion / 100, text=f"Puntuación de riesgo: {puntuacion} / 100")

        # 4. Lista de motivos encontrados.
        st.subheader("Motivos detectados")
        if motivos:
            for motivo in motivos:
                st.write(f"- {motivo}")
        else:
            st.write("No se han detectado señales claras de phishing.")

        # 5. Recomendación opcional de ia_helper.py indicando si viene de la API o del respaldo local.
        recomendacion, origen = obtener_recomendacion_con_origen(motivos, nivel=nivel)
        etiqueta_origen = "API de IA" if origen == "api" else "respaldo local"
        st.subheader(f"Recomendación ({etiqueta_origen})")
        st.info(recomendacion)
