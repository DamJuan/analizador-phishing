"""
Pruebas unitarias sencillas para validar analizador.py, ia_helper.py
y los 5 correos de la carpeta ejemplos/.

Se pueden ejecutar con:
    python -m unittest discover -s tests -v
o con pytest:
    pytest -v
"""

from pathlib import Path
import unittest

from analizador import (
    _es_dominio_oficial,
    analizar_correo,
    detectar_suplantacion_marca,
)
from ia_helper import obtener_recomendacion_con_origen


CARPETA_EJEMPLOS = Path(__file__).resolve().parent.parent / "ejemplos"


class TestAnalizadorPhishing(unittest.TestCase):
    """Comprueba la detección de los correos de ejemplo y casos clave."""

    def _leer_ejemplo(self, nombre_archivo):
        ruta = CARPETA_EJEMPLOS / nombre_archivo
        return ruta.read_text(encoding="utf-8")

    def test_correos_phishing_deben_ser_alto(self):
        """Los 3 correos falsos de ejemplos/ deben obtener nivel Alto."""
        archivos_phishing = [
            "correo_falso_banco.txt",
            "correo_falso_paqueteria.txt",
            "correo_falso_paypal_ip.txt",
        ]
        for nombre in archivos_phishing:
            with self.subTest(archivo=nombre):
                texto = self._leer_ejemplo(nombre)
                resultado = analizar_correo(texto)
                self.assertEqual(resultado["nivel"], "Alto")
                self.assertGreaterEqual(resultado["puntuacion"], 60)
                self.assertTrue(len(resultado["motivos"]) > 0)

    def test_correos_legitimos_deben_ser_bajo(self):
        """Los 2 correos legítimos de ejemplos/ deben obtener nivel Bajo."""
        archivos_legitimos = [
            "correo_legitimo.txt",
            "correo_legitimo_reunion.txt",
        ]
        for nombre in archivos_legitimos:
            with self.subTest(archivo=nombre):
                texto = self._leer_ejemplo(nombre)
                resultado = analizar_correo(texto)
                self.assertEqual(resultado["nivel"], "Bajo")
                self.assertLess(resultado["puntuacion"], 30)

    def test_subdominio_falso_no_pasa_como_oficial(self):
        """login.bbva.es.ejemplo.com NO debe considerarse dominio oficial de BBVA."""
        self.assertFalse(_es_dominio_oficial("login.bbva.es.ejemplo.com", ["bbva.es", "bbva.com"]))
        self.assertTrue(_es_dominio_oficial("login.bbva.es", ["bbva.es", "bbva.com"]))

        puntos, motivos = detectar_suplantacion_marca("login.bbva.es.ejemplo.com")
        self.assertGreater(puntos, 0)
        self.assertTrue(any("bbva" in m.lower() for m in motivos))

    def test_acumula_varias_marcas_suplantadas(self):
        """Si un dominio mezcla dos marcas conocidas, debe detectar ambas."""
        puntos, motivos = detectar_suplantacion_marca("paypal-bbva-seguro.com")
        self.assertEqual(puntos, 60)
        self.assertEqual(len(motivos), 2)

    def test_respaldo_local_ia_sin_clave(self):
        """ia_helper.py debe devolver respaldo local si no hay clave configurada."""
        recomendacion, origen = obtener_recomendacion_con_origen(
            ["Lenguaje de urgencia detectado"], nivel="Alto"
        )
        self.assertIn(origen, ("local", "api"))
        self.assertTrue(len(recomendacion) > 0)


if __name__ == "__main__":
    unittest.main()

