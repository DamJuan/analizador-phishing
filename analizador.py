"""
Analizador básico de correos de phishing.

Este módulo contiene funciones simples y separadas para detectar señales
habituales de phishing en un correo electrónico:
- Palabras o frases de urgencia.
- Enlaces acortados o con características sospechosas.
- Direcciones IP usadas en lugar de dominios en las URLs.
- Dominios que imitan a empresas conocidas (suplantación o typosquatting).
"""

import difflib
import ipaddress
import re
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Configuración y listas de referencia
# ---------------------------------------------------------------------------

# Palabras o expresiones habituales para meter prisa o miedo a la víctima.
PALABRAS_URGENCIA = [
    "urgente",
    "inmediato",
    "inmediatamente",
    "ahora mismo",
    "último aviso",
    "ultimo aviso",
    "cuenta suspendida",
    "cuenta bloqueada",
    "será suspendida",
    "sera suspendida",
    "verifique su cuenta",
    "verifica tu cuenta",
    "confirme su identidad",
    "acción requerida",
    "accion requerida",
    "en las próximas 24 horas",
    "en las proximas 24 horas",
    "caduca hoy",
    "actividad sospechosa",
    "acceso no autorizado",
]

# Dominios conocidos de acortadores de enlaces.
ACORTADORES_CONOCIDOS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
}

# Extensiones de dominio (TLD) usadas con frecuencia en campañas de phishing.
TLDS_SOSPECHOSOS = {
    ".xyz",
    ".top",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".click",
    ".link",
    ".work",
    ".support",
}

# Empresas conocidas y sus dominios oficiales principales.
MARCAS_CONOCIDAS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.es"],
    "netflix": ["netflix.com"],
    "bbva": ["bbva.es", "bbva.com"],
    "santander": ["bancosantander.es", "santander.com"],
    "caixabank": ["caixabank.es"],
    "correos": ["correos.es"],
    "dhl": ["dhl.com", "dhl.es"],
}


# ---------------------------------------------------------------------------
# Funciones auxiliares para extraer URLs y dominios
# ---------------------------------------------------------------------------

def extraer_urls(texto):
    """Busca y devuelve una lista con las URLs encontradas en el texto."""
    if not texto:
        return []

    # Expresión regular para detectar enlaces que empiezan por http://, https:// o www.
    patron = r"(?:https?://|www\.)[^\s<>\"'()\]\[{}]+"
    encontradas = re.findall(patron, texto, flags=re.IGNORECASE)

    # Limpiamos signos de puntuación finales que a veces quedan pegados (.,;:)
    urls_limpias = []
    for url in encontradas:
        url_limpia = url.rstrip(".,;:!?")
        if url_limpia not in urls_limpias:
            urls_limpias.append(url_limpia)

    return urls_limpias


def extraer_dominio(entrada):
    """
    Extrae el dominio limpio (en minúsculas y sin 'www.') a partir de:
    - Una URL (ej. 'https://www.ejemplo.com/login' -> 'ejemplo.com')
    - Un correo o remitente (ej. 'Soporte <info@ejemplo.com>' -> 'ejemplo.com')
    """
    if not entrada:
        return ""

    texto = entrada.strip().lower()

    # Si es un remitente con formato "Nombre <correo@dominio.com>", sacamos el correo.
    coincidencia_angular = re.search(r"<([^>]+)>", texto)
    if coincidencia_angular:
        texto = coincidencia_angular.group(1).strip()

    # Si contiene '@' y no empieza por http, asumimos que es una dirección de correo.
    if "@" in texto and not texto.startswith(("http://", "https://")):
        dominio = texto.split("@")[-1].strip()
        return dominio.removeprefix("www.")

    # Si la URL no tiene esquema (ej. 'www.ejemplo.com'), añadimos 'http://' para parsearla.
    if not texto.startswith(("http://", "https://")):
        texto = "http://" + texto

    parsed = urlparse(texto)
    dominio = parsed.hostname or ""

    return dominio.removeprefix("www.")


# ---------------------------------------------------------------------------
# Funciones de detección de señales de phishing
# ---------------------------------------------------------------------------

def detectar_urgencia(texto):
    """
    Analiza el texto buscando palabras o frases de urgencia.
    Devuelve una tupla: (puntos, lista_de_motivos).
    """
    if not texto:
        return 0, []

    texto_min = texto.lower()
    coincidencias = [
        palabra for palabra in PALABRAS_URGENCIA if palabra in texto_min
    ]

    if not coincidencias:
        return 0, []

    # Asignamos 10 puntos por cada expresión detectada, con un máximo de 30 puntos.
    puntos = min(len(coincidencias) * 10, 30)
    ejemplos = ", ".join(f"'{p}'" for p in coincidencias[:3])
    motivo = f"Lenguaje de urgencia o presión detectado ({ejemplos})."

    return puntos, [motivo]


def _es_ip(dominio):
    """Devuelve True si el dominio recibido es una dirección IP válida."""
    try:
        ipaddress.ip_address(dominio)
        return True
    except ValueError:
        return False


def detectar_ip_en_urls(urls):
    """
    Comprueba si alguna URL usa una dirección IP en lugar de un nombre de dominio.
    Devuelve una tupla: (puntos, lista_de_motivos).
    """
    puntos = 0
    motivos = []

    for url in urls:
        dominio = extraer_dominio(url)
        if dominio and _es_ip(dominio):
            puntos += 30
            motivos.append(
                f"La URL '{url}' usa una dirección IP ({dominio}) en lugar de un dominio."
            )

    # Limitamos el aporte máximo de esta señal para mantener la escala equilibrada.
    return min(puntos, 40), motivos


def detectar_enlaces_sospechosos(urls):
    """
    Revisa si hay enlaces acortados, sin HTTPS, con '@' o con extensiones sospechosas.
    Devuelve una tupla: (puntos, lista_de_motivos).
    """
    puntos = 0
    motivos = []

    for url in urls:
        dominio = extraer_dominio(url)
        if not dominio:
            continue

        es_ip = _es_ip(dominio)

        # 1. Comprobar si es un acortador de URLs.
        if dominio in ACORTADORES_CONOCIDOS:
            puntos += 20
            motivos.append(f"Enlace acortado detectado ({dominio}), oculta el destino real.")

        # 2. Comprobar si contiene '@' dentro de la URL (técnica para confundir al usuario).
        if "@" in url:
            puntos += 25
            motivos.append(f"La URL '{url}' contiene '@' para ocultar el dominio real.")

        # 3. Comprobar si usa HTTP sin cifrado en lugar de HTTPS.
        if url.lower().startswith("http://"):
            puntos += 10
            motivos.append(f"Enlace sin cifrado HTTPS detectado ('{url}').")

        # 4. Comprobar si usa un TLD frecuente en sitios fraudulentos (solo si no es IP).
        if not es_ip:
            for tld in TLDS_SOSPECHOSOS:
                if dominio.endswith(tld):
                    puntos += 15
                    motivos.append(f"El dominio '{dominio}' usa una extensión sospechosa ({tld}).")
                    break

            # 5. Comprobar exceso de subdominios (ej. login.seguro.banco.ejemplo.com).
            if dominio.count(".") >= 3:
                puntos += 10
                motivos.append(f"El dominio '{dominio}' tiene demasiados subdominios.")

    return min(puntos, 40), motivos


def _normalizar_homoglifos(texto):
    """Reemplaza caracteres típicos usados para engañar visualmente (ej. 0->o, 1->l)."""
    reemplazos = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "@": "a",
        "$": "s",
    })
    return texto.translate(reemplazos).replace("rn", "m").replace("vv", "w")


def _es_dominio_oficial(dominio, dominios_oficiales):
    """
    Devuelve True solo si el dominio es exactamente el oficial o un subdominio
    real suyo (por ejemplo, 'login.bbva.es' sí es oficial, pero
    'login.bbva.es.ejemplo.com' NO lo es).
    """
    dominio_limpio = dominio.lower().strip().rstrip(".")
    for oficial in dominios_oficiales:
        oficial_limpio = oficial.lower().strip().rstrip(".")
        if dominio_limpio == oficial_limpio or dominio_limpio.endswith("." + oficial_limpio):
            return True
    return False


def detectar_suplantacion_marca(dominio, origen="enlace"):
    """
    Comprueba si un dominio intenta imitar a una empresa conocida.
    Acumula puntos y motivos de todas las marcas detectadas.
    'origen' sirve para indicar en el motivo si viene del remitente o de un enlace.
    Devuelve una tupla: (puntos, lista_de_motivos).
    """
    if not dominio:
        return 0, []

    dominio_limpio = dominio.lower().strip().rstrip(".")
    dominio_normalizado = _normalizar_homoglifos(dominio_limpio)
    etiquetas = [parte for parte in dominio_limpio.split(".")[:-1] if parte]
    if not etiquetas:
        etiquetas = [dominio_limpio]

    puntos = 0
    motivos = []

    for marca, oficiales in MARCAS_CONOCIDAS.items():
        # Si pertenece realmente al dominio oficial de esta marca, pasamos a la siguiente.
        if _es_dominio_oficial(dominio_limpio, oficiales):
            continue

        # Caso 1: El dominio completo incluye el nombre de la marca (ej. 'login.bbva.es.ejemplo.com').
        if marca in dominio_limpio or marca in dominio_normalizado:
            puntos += 35
            motivos.append(
                f"El dominio del {origen} ('{dominio}') imita o incluye el nombre de '{marca}' sin ser oficial."
            )
            continue

        # Caso 2: Alguna parte del dominio es muy parecida a la marca (typosquatting, ej. 'paypa1' o 'goggle').
        for etiqueta in etiquetas:
            etiqueta_norm = _normalizar_homoglifos(etiqueta)
            similitud = difflib.SequenceMatcher(None, etiqueta_norm, marca).ratio()
            if similitud >= 0.78:
                puntos += 35
                motivos.append(
                    f"El dominio del {origen} ('{dominio}') se parece demasiado a la marca '{marca}'."
                )
                break

    return min(puntos, 60), motivos


def detectar_desajuste_remitente_enlace(remitente, urls):
    """
    Detecta si alguna URL usa el dominio del remitente como subdominio falso
    (por ejemplo: 'sso.portal-empleados.es.identidad-rrhh.com' cuando el
    remitente es 'rrhh@portal-empleados.es').
    Devuelve una tupla: (puntos, lista_de_motivos).
    """
    dominio_remitente = extraer_dominio(remitente)
    if not dominio_remitente or _es_ip(dominio_remitente):
        return 0, []

    puntos = 0
    motivos = []

    for url in urls:
        dominio_enlace = extraer_dominio(url)
        # Ignoramos vacíos, direcciones IP y acortadores ya tratados aparte.
        if (
            not dominio_enlace
            or _es_ip(dominio_enlace)
            or dominio_enlace in ACORTADORES_CONOCIDOS
        ):
            continue

        # Si es el mismo dominio o un subdominio oficial real, es legítimo.
        if (
            dominio_enlace == dominio_remitente
            or dominio_enlace.endswith("." + dominio_remitente)
        ):
            continue

        # Si el dominio del remitente aparece incrustado dentro de otro dominio, es suplantación.
        if dominio_remitente in dominio_enlace:
            puntos += 40
            motivos.append(
                f"El enlace '{dominio_enlace}' usa el dominio del remitente "
                f"('{dominio_remitente}') como subdominio falso."
            )

    return min(puntos, 40), motivos


# ---------------------------------------------------------------------------
# Cálculo de nivel y función principal
# ---------------------------------------------------------------------------

def calcular_nivel(puntuacion):
    """Clasifica la puntuación de riesgo (0-100) en Bajo, Medio o Alto."""
    if puntuacion >= 60:
        return "Alto"
    if puntuacion >= 30:
        return "Medio"
    return "Bajo"


def analizar_correo(texto, remitente=None, url=None):
    """
    Analiza un correo electrónico y devuelve un diccionario con:
    - puntuacion: entero entre 0 y 100
    - nivel: 'Bajo', 'Medio' o 'Alto'
    - motivos: lista de explicaciones de las señales detectadas
    """
    texto = texto or ""
    puntuacion_total = 0
    motivos = []

    # 1. Reunir todas las URLs del texto y la URL opcional (sin duplicados).
    urls = extraer_urls(texto)
    if url and url.strip() and url.strip() not in urls:
        urls.append(url.strip())

    # 2. Detectar palabras de urgencia en el cuerpo del correo.
    pts_urgencia, mot_urgencia = detectar_urgencia(texto)
    puntuacion_total += pts_urgencia
    motivos.extend(mot_urgencia)

    # 3. Detectar direcciones IP usadas en URLs.
    pts_ip, mot_ip = detectar_ip_en_urls(urls)
    puntuacion_total += pts_ip
    motivos.extend(mot_ip)

    # 4. Detectar enlaces acortados o sospechosos.
    pts_enlaces, mot_enlaces = detectar_enlaces_sospechosos(urls)
    puntuacion_total += pts_enlaces
    motivos.extend(mot_enlaces)

    # 5. Detectar suplantación de marca en los dominios de las URLs.
    dominios_revisados = set()
    for enlace in urls:
        dominio = extraer_dominio(enlace)
        if dominio and dominio not in dominios_revisados:
            dominios_revisados.add(dominio)
            pts_marca, mot_marca = detectar_suplantacion_marca(dominio, origen="enlace")
            puntuacion_total += pts_marca
            motivos.extend(mot_marca)

    # 6. Detectar suplantación de marca en el remitente (si se proporcionó).
    if remitente:
        dominio_remitente = extraer_dominio(remitente)
        if dominio_remitente:
            pts_remitente, mot_remitente = detectar_suplantacion_marca(
                dominio_remitente, origen="remitente"
            )
            puntuacion_total += pts_remitente
            motivos.extend(mot_remitente)

        # 6b. Detectar si algún enlace usa el dominio del remitente como subdominio falso.
        if urls:
            pts_desajuste, mot_desajuste = detectar_desajuste_remitente_enlace(
                remitente, urls
            )
            puntuacion_total += pts_desajuste
            motivos.extend(mot_desajuste)

    # 7. Limitar la puntuación entre 0 y 100 y calcular el nivel final.
    puntuacion_final = max(0, min(puntuacion_total, 100))
    nivel = calcular_nivel(puntuacion_final)

    # Eliminamos posibles motivos repetidos manteniendo el orden.
    motivos_unicos = list(dict.fromkeys(motivos))

    return {
        "puntuacion": puntuacion_final,
        "nivel": nivel,
        "motivos": motivos_unicos,
    }


# ---------------------------------------------------------------------------
# Pruebas rápidas si se ejecuta el archivo directamente
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    ejemplo_phishing = (
        "URGENTE: Su cuenta será suspendida en las próximas 24 horas. "
        "Verifique su cuenta ahora mismo en http://paypa1-seguridad.xyz/login "
        "o mediante https://bit.ly/3xEjemplo"
    )
    resultado = analizar_correo(
        texto=ejemplo_phishing,
        remitente="Soporte <alerta@paypa1.com>",
        url="http://192.168.1.50/verificar",
    )
    print("Resultado phishing:", resultado)

    ejemplo_seguro = (
        "Hola, te enviamos el resumen mensual de tu factura. "
        "Puedes consultarlo en https://www.bbva.es cuando quieras."
    )
    resultado_seguro = analizar_correo(
        texto=ejemplo_seguro,
        remitente="notificaciones@bbva.es",
    )
    print("Resultado seguro:", resultado_seguro)

    ejemplo_spear = (
        "Hola, necesitamos que revises tu ficha de empleado en el siguiente enlace: "
        "https://sso.portal-empleados.es.identidad-rrhh.com/login/confirmar"
    )
    resultado_spear = analizar_correo(
        texto=ejemplo_spear,
        remitente="rrhh@portal-empleados.es",
    )
    print("Resultado spear phishing:", resultado_spear)
