import json
import logging
import os
import tempfile
import threading
import time
from config import NOME_ARQUIVO_CVES
from utils import validar_cve

CACHE_NA_TTL_SEGUNDOS = 86400  # 24h para reconsultar CVEs salvas sem nota CVSS ("N/A")

try:
    import requests
    TEM_REQUESTS = True
except ImportError:
    requests = None
    TEM_REQUESTS = False
    import urllib.request
    import urllib.error

_CVE_LOCK = threading.RLock()

def carregar_cves_locais():
    with _CVE_LOCK:
        if not os.path.exists(NOME_ARQUIVO_CVES):
            return {}
        try:
            with open(NOME_ARQUIVO_CVES, "r", encoding="utf-8-sig") as f:
                dados = json.load(f)
                return dados if isinstance(dados, dict) else {}
        except Exception:
            return {}

def obter_mapa_severidades_locais():
    cves_locais = carregar_cves_locais()
    mapa = {}
    for codigo, dados in cves_locais.items():
        if not isinstance(dados, dict):
            continue
        cvss = dados.get("cvss")
        try:
            score = float(cvss)
            if 0.0 <= score <= 10.0:
                mapa[str(codigo).strip().upper()] = score
        except (TypeError, ValueError):
            continue
    return mapa

def guardar_cve_local(codigo_cve, dados_cve):
    with _CVE_LOCK:
        dados_locais = carregar_cves_locais()
        dados_locais[codigo_cve] = dados_cve
        diretorio = os.path.dirname(os.path.abspath(NOME_ARQUIVO_CVES))
        os.makedirs(diretorio, exist_ok=True)
        arquivo_temp = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=diretorio,
                prefix=".cves_",
                suffix=".tmp",
                delete=False,
            ) as f:
                arquivo_temp = f.name
                json.dump(dados_locais, f, indent=4, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(arquivo_temp, NOME_ARQUIVO_CVES)
            return True
        except Exception as e:
            logging.error(f"⚠️ Erro ao salvar cache da CVE: {e}")
            if arquivo_temp and os.path.exists(arquivo_temp):
                try:
                    os.remove(arquivo_temp)
                except OSError:
                    pass
            return False

def traduzir_severidade(cvss_score):
    try:
        score = float(cvss_score)
        if score >= 9.0:
            return (
                "🚨 CRÍTICO (Ação Urgente!)",
                "#ef4444",
                "💡 Ação Recomendada: Aplicar patch de segurança IMEDIATAMENTE e isolar o ativo se possível.",
            )
        elif score >= 7.0:
            return (
                "⚠️ ALTO (Atenção Prioritária)",
                "#f97316",
                "💡 Ação Recomendada: Agendar atualização do software o quanto antes.",
            )
        elif score >= 4.0:
            return (
                "🟡 MÉDIO (Planejar Correção)",
                "#eab308",
                "💡 Ação Recomendada: Corrigir na próxima janela de manutenção programada.",
            )
        else:
            return (
                "🟢 BAIXO (Risco Reduzido)",
                "#10b981",
                "💡 Ação Recomendada: Monitorar o ativo; correção opcional.",
            )
    except (ValueError, TypeError):
        return (
            "❓ Desconhecido / Não Avaliado",
            "#94a3b8",
            "💡 Ação Recomendada: Consultar a documentação do fornecedor do software.",
        )

def _extrair_cvss_nvd(metrics):
    if not isinstance(metrics, dict):
        return "N/A", None
    for chave_metrica, versao in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        lista = metrics.get(chave_metrica) or []
        for item in lista:
            score = item.get("cvssData", {}).get("baseScore")
            if score is not None:
                return score, versao
    return "N/A", None


def _enriquecer_severidade(estrutura_cve):
    rotulo, cor, recomendacao = traduzir_severidade(estrutura_cve.get("cvss"))
    estrutura_cve.setdefault("severidade_label", rotulo)
    estrutura_cve.setdefault("severidade_cor", cor)
    estrutura_cve.setdefault("recomendacao", recomendacao)
    return estrutura_cve


def consultar_cve_nvd(codigo_cve):
    codigo_limpo = str(codigo_cve or "").strip().upper()

    if not validar_cve(codigo_limpo):
        return {
            "erro": "Formato de CVE inválido! Use o padrão: CVE-AAAA-NNNN (ex: CVE-2021-44228)"
        }

    cves_locais = carregar_cves_locais()
    if codigo_limpo in cves_locais:
        dados_cache = cves_locais[codigo_limpo].copy()
        cvss_cache = dados_cache.get("cvss")
        cached_at = dados_cache.get("cached_at", 0)
        sem_nota_expirada = (
            cvss_cache in (None, "", "N/A")
            and (time.time() - float(cached_at or 0)) > CACHE_NA_TTL_SEGUNDOS
        )
        if not sem_nota_expirada:
            dados_cache["origem"] = "local"
            return _enriquecer_severidade(dados_cache)

    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={codigo_limpo}"
    headers = {"User-Agent": "MeuAppPython/1.0"}

    try:
        dados = None
        if TEM_REQUESTS:
            resposta = requests.get(url, headers=headers, timeout=10)
            if resposta.status_code == 200:
                dados = resposta.json()
            else:
                return {"erro": f"Erro na resposta da NVD. Código HTTP: {resposta.status_code}"}
        else:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    corpo = resp.read().decode("utf-8")
                    dados = json.loads(corpo)
                else:
                    return {"erro": f"Erro na resposta da NVD. Código HTTP: {resp.status}"}

        if not dados:
            return {"erro": "Resposta vazia da NVD."}

        vulnerabilidades = dados.get("vulnerabilities", [])
        if not vulnerabilidades:
            return {
                "erro": "Vulnerabilidade não encontrada na base de dados oficial da NVD."
            }

        cve_data = vulnerabilidades[0].get("cve", {})
        descriptions = cve_data.get("descriptions", [])
        descricao_en = "Descrição não disponível."
        for d in descriptions:
            if d.get("lang") == "en":
                descricao_en = d.get("value")
                break

        metrics = cve_data.get("metrics", {})
        cvss_score, cvss_versao = _extrair_cvss_nvd(metrics)

        estrutura_cve = {
            "id": codigo_limpo,
            "cvss": cvss_score,
            "cvss_versao": cvss_versao,
            "descricao_en": descricao_en,
            "descricao": descricao_en,
            "origem": "api",
            "cached_at": int(time.time()),
        }
        _enriquecer_severidade(estrutura_cve)

        guardar_cve_local(codigo_limpo, estrutura_cve)
        return estrutura_cve

    except Exception as e:
        logging.warning(f"Falha na conexão com a NVD para {codigo_limpo}: {e}")
        return {"erro": "Falha na conexão com a base NVD. Tente novamente mais tarde."}
