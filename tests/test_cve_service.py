import time
from types import SimpleNamespace
import pytest
from services import cve_service


def _mock_nvd_response(metrics_dict, descricao="Test vulnerability", status_code=200):
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "descriptions": [{"lang": "en", "value": descricao}],
                    "metrics": metrics_dict,
                }
            }
        ]
    }
    return SimpleNamespace(status_code=status_code, json=lambda: payload)


def test_cve_fallback_cvss_v30_v40_v2_e_na(tmp_path, monkeypatch):
    arquivo_cves = tmp_path / "cves.json"
    monkeypatch.setattr(cve_service, "NOME_ARQUIVO_CVES", str(arquivo_cves))
    monkeypatch.setattr(cve_service, "TEM_REQUESTS", True)

    # CVSS v3.0 fallback
    monkeypatch.setattr(
        cve_service,
        "requests",
        SimpleNamespace(
            get=lambda *a, **kw: _mock_nvd_response({"cvssMetricV30": [{"cvssData": {"baseScore": 8.8}}]})
        ),
    )
    res_30 = cve_service.consultar_cve_nvd("CVE-2018-1000")
    assert res_30["cvss"] == 8.8
    assert res_30["cvss_versao"] == "3.0"
    assert "recomendacao" in res_30

    # CVSS v4.0 fallback
    monkeypatch.setattr(
        cve_service,
        "requests",
        SimpleNamespace(
            get=lambda *a, **kw: _mock_nvd_response({"cvssMetricV40": [{"cvssData": {"baseScore": 9.3}}]})
        ),
    )
    res_40 = cve_service.consultar_cve_nvd("CVE-2025-1000")
    assert res_40["cvss"] == 9.3
    assert res_40["cvss_versao"] == "4.0"

    # CVSS v2 fallback
    monkeypatch.setattr(
        cve_service,
        "requests",
        SimpleNamespace(
            get=lambda *a, **kw: _mock_nvd_response({"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]})
        ),
    )
    res_2 = cve_service.consultar_cve_nvd("CVE-2010-1000")
    assert res_2["cvss"] == 5.0
    assert res_2["cvss_versao"] == "2.0"

    # Sem métricas -> N/A, mas reconsulta após TTL expirar
    monkeypatch.setattr(
        cve_service,
        "requests",
        SimpleNamespace(get=lambda *a, **kw: _mock_nvd_response({})),
    )
    res_na = cve_service.consultar_cve_nvd("CVE-2026-9999")
    assert res_na["cvss"] == "N/A"
    assert "Desconhecido" in res_na["severidade_label"]

    # Força cache expirado e verifica reconsulta
    cves = cve_service.carregar_cves_locais()
    cves["CVE-2026-9999"]["cached_at"] = int(time.time()) - cve_service.CACHE_NA_TTL_SEGUNDOS - 10
    cve_service.guardar_cve_local("CVE-2026-9999", cves["CVE-2026-9999"])

    monkeypatch.setattr(
        cve_service,
        "requests",
        SimpleNamespace(
            get=lambda *a, **kw: _mock_nvd_response({"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]})
        ),
    )
    res_atualizado = cve_service.consultar_cve_nvd("CVE-2026-9999")
    assert res_atualizado["cvss"] == 9.8
    assert res_atualizado["origem"] == "api"


def test_cve_rejeita_digitos_unicode():
    res = cve_service.consultar_cve_nvd("CVE-٢٠٢١-١٢٣٤")
    assert "erro" in res
