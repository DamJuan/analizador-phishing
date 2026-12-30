"""
Módulo opcional para generar una recomendación breve usando una API de IA.

Si no hay una clave de API configurada en el archivo .env (o en las variables
de entorno del sistema), devuelve un mensaje por defecto sin lanzar errores.
"""

import json
import os
from pathlib import Path
import urllib.error
import urllib.request


# URL de la API compatible con OpenAI Chat Completions.
API_URL_POR_DEFECTO = "https://api.openai.com/v1/chat/completions"
MODELO_POR_DEFECTO = "gpt-4o-mini"


# ---------------------------------------------------------------------------
# Lectura sencilla del archivo .env
# ---------------------------------------------------------------------------

def _cargar_env(ruta_env=".env"):
    """
    Lee pares CLAVE=VALOR desde un archivo .env si existe y los carga
    en os.environ sin depender de librerías externas.
    """
    archivo = Path(ruta_env)
    if not archivo.is_file():
        return

    for linea in archivo.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        # Ignoramos líneas vacías o comentarios.
        if not linea or linea.startswith("#") or "=" not in linea:
            continue

        clave, valor = linea.split("=", 1)
        clave = clave.strip()
        valor = valor.strip().strip('"').strip("'")

        # Solo la guardamos si no estaba ya definida en el entorno.
        if clave:
            os.environ.setdefault(clave, valor)


# ---------------------------------------------------------------------------
# Mensajes de respaldo cuando no se usa la API
# ---------------------------------------------------------------------------

def _recomendacion_por_defecto(motivos, nivel=None):
    """Devuelve un consejo práctico sin necesidad de conexión con la API."""
    if not motivos:
        return (
            "No se han detectado señales claras de phishing. Aun así, "
            "comprueba siempre que el remitente sea de confianza antes de "
            "hacer clic en enlaces o descargar archivos."
        )

    if nivel == "Alto":
        return (
            "Riesgo alto: no hagas clic en los enlaces ni respondas al correo. "
            "Si tienes dudas, contacta directamente con la empresa por su web "
            "o teléfono oficial."
        )

    return (
        "Se han detectado señales sospechosas. Revisa con cuidado el dominio "
        "del remitente y no introduzcas contraseñas ni datos bancarios desde "
        "los enlaces de este correo."
    )


# ---------------------------------------------------------------------------
# Función principal
# ---------------------------------------------------------------------------

def obtener_recomendacion_con_origen(motivos, nivel=None):
    """
    Recibe la lista de motivos detectados y devuelve una tupla (recomendacion, origen):
    - origen == 'api': la respuesta vino de la API de IA.
    - origen == 'local': se usó el mensaje de respaldo local (sin clave o ante error).
    """
    # Si no hay motivos sospechosos, no hace falta gastar una llamada a la API.
    if not motivos:
        return _recomendacion_por_defecto(motivos, nivel), "local"

    # Cargamos variables desde .env si el archivo existe.
    _cargar_env()

    api_key = os.getenv("OPENAI_API_KEY") or os.getenv("IA_API_KEY")
    if not api_key:
        return _recomendacion_por_defecto(motivos, nivel), "local"

    api_url = os.getenv("IA_API_URL", API_URL_POR_DEFECTO)
    modelo = os.getenv("IA_MODEL", MODELO_POR_DEFECTO)

    # Preparamos las instrucciones para que la IA responda de forma breve y clara.
    lista_motivos = "\n".join(f"- {m}" for m in motivos)
    prompt_usuario = (
        "Un analizador de phishing ha detectado las siguientes señales en un correo:\n"
        f"{lista_motivos}\n\n"
        "Escribe una recomendación breve en español (máximo 2 o 3 frases, "
        "clara y práctica) indicando qué debe hacer el usuario."
    )

    cuerpo = {
        "model": modelo,
        "messages": [
            {
                "role": "system",
                "content": "Eres un asistente de ciberseguridad que da consejos breves y claros.",
            },
            {
                "role": "user",
                "content": prompt_usuario,
            },
        ],
        "temperature": 0.3,
        "max_tokens": 120,
    }

    datos = json.dumps(cuerpo).encode("utf-8")
    peticion = urllib.request.Request(
        api_url,
        data=datos,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(peticion, timeout=10) as respuesta:
            resultado = json.loads(respuesta.read().decode("utf-8"))
            texto_ia = resultado["choices"][0]["message"]["content"].strip()
            if texto_ia:
                return texto_ia, "api"
            return _recomendacion_por_defecto(motivos, nivel), "local"
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, IndexError, TimeoutError, ValueError):
        # Si hay cualquier problema de red, clave inválida o formato, no rompemos la app.
        return _recomendacion_por_defecto(motivos, nivel), "local"


def obtener_recomendacion_ia(motivos, nivel=None):
    """
    Mantiene la firma simple original: devuelve solo el texto de recomendación.
    """
    recomendacion, _ = obtener_recomendacion_con_origen(motivos, nivel=nivel)
    return recomendacion

