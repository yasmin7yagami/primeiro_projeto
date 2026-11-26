# 🛡️ Trabalho 02 — Aplicação de Inventário em Orientação a Objetos e Análise de Risco

**Aluna:** Yasmin Araujo Miranda  
**Matrícula:** 12621CBS218  
**Curso / Disciplina:** Bacharelado em Cibersegurança — Universidade Federal de Uberlândia (UFU)  
**Identificador Oficial do Projeto:** `trab02_2026_2_12621cbs218`  
**Porta Externa Alocada no Servidor:** `2218` (Calculada por $2000 + 218$)  
**Ciclo de Aprendizagem:** Sprints 3, 4 e 5  
**Data Limite de Entrega:** 27/11/2026  

---

## 📌 Atendimento aos Requisitos Oficiais (Tabela 1 do Edital)

| Nº | Requisito Oficial | Peso | Status | Implementação |
| :-: | :--- | :-: | :-: | :--- |
| **1** | Cada ativo deve ser representado por um objeto individual (`classe equipamentos`), com subclasses derivadas. | **20%** | Concluído | Classes em `models.py`: `Equipamento` / `Ativo` (superclasse abstrata) com subclasses `Servidor`, `RoteadorSwitch`, `Computador` e `Impressora`, métodos polimórficos (`exibir_detalhes`, `fator_exposicao`) e encapsulamento com `@property`. |
| **2** | Cada ativo deve ser armazenado em arquivo formato JSON constituído por um **array (lista) de objetos JSON**. | **20%** | Concluído | `repositories/json_repository.py` serializa e persiste em disco como lista JSON `[ {...}, {...} ]` com escrita atômica em arquivo temporário (`.tmp` + `os.replace`). Dependências entre ativos são preservadas no mesmo arquivo. |
| **3** | A aplicação deve ser executada em um container e permanecer em funcionamento por, no mínimo, **24 horas**. | **45%** | Concluído | `Dockerfile` e `compose.yaml` com imagem leve `python:3.11-slim`, usuário não-root, monitor contínuo daemon a cada 60s, healthcheck automático e dashboard web servido na porta interna 8000 (porta externa 2218). |
| **4** | Cálculo do risco efetivo por meio do **modelo linear** ($x = b + Ax \iff (I - A)x = b$), com verificação prévia de invertibilidade. | **15%** | Concluído | `services/risco_service.py` calcula $M$, $v$, $b$, $A$, valida invertibilidade e número de condição de $(I - A)$, e resolve o sistema linear diretamente. Consulta interativa no dashboard web e via API REST. |

---

## 📐 Modelo de Análise de Risco por Álgebra Linear 

O modelo implementado segue rigorosamente as equações do edital:
1. **Matriz de Incidência $M \in \{0, 1\}^{n \times m}$:** $M_{ij} = 1$ se o equipamento $i$ é afetado pela vulnerabilidade $j$.
2. **Vetor de Severidade $v \in \mathbb{R}^m$:** Severidade de cada vulnerabilidade (nota CVSS v3).
3. **Risco Próprio $b = M \cdot v$:** Ponderado pelo método polimórfico `fator_exposicao()` de cada tipo de equipamento (`Servidor = 1.25`, `RoteadorSwitch = 1.10`, `Computador = 0.85`, `Impressora = 0.50`).
4. **Matriz de Dependências $A \in \mathbb{R}^{n \times n}$:** Fração do risco do equipamento $j$ transmitida ao equipamento $i$, com $A_{ii} = 0$, $A_{ij} \in [0, 1)$ e $\sum_j A_{ij} < 1$ (garante dominância diagonal estrita).
5. **Risco Efetivo $x \in \mathbb{R}^n$:**
   $$x = b + Ax \iff (I - A)x = b$$
6. **Invertibilidade:** O sistema verifica $\det(I - A) \neq 0$ e o número de condição $\text{cond}(I - A)$ antes da resolução direta por eliminação gaussiana / NumPy.

### 🧪 Cenário Resolvido à Mão (Testado e Validado)
Conforme exigido na Seção 2 do edital, o modelo foi validado com o seguinte cenário de 3 equipamentos:
* **E1 (ID 101):** Servidor Web (fator 1.25), com `CVE-2021-44228` (CVSS 10.0) $\implies b_1 = 1.25 \times 10.0 = 12.5$
* **E2 (ID 102):** Servidor Banco de Dados (fator 1.25), com `CVE-2022-22965` (CVSS 8.0) $\implies b_2 = 1.25 \times 8.0 = 10.0$
* **E3 (ID 103):** Roteador de Borda (fator 1.10), sem vulnerabilidades $\implies b_3 = 0.0$
* **Dependências:** E1 depende de E2 ($A_{12} = 0.30$); E3 depende de E1 ($A_{31} = 0.20$).

$$I - A = \begin{pmatrix} 1 & -0.30 & 0 \\ 0 & 1 & 0 \\ -0.20 & 0 & 1 \end{pmatrix}, \quad b = \begin{pmatrix} 12.5 \\ 10.0 \\ 0.0 \end{pmatrix}$$
* $\det(I - A) = 1.0 \neq 0$ (Invertível!).
* **Solução:**
  * $x_2 = 10.0$
  * $x_1 = 12.5 + 0.30(10.0) = \mathbf{15.5}$
  * $x_3 = 0.20(15.5) = \mathbf{3.1}$
  * Vetor de Risco Efetivo: $x = [15.5, 10.0, 3.1]^T$ (cobertura em `tests/test_analise_risco.py`).

> **Atenção — cenário de teste × dados de demonstração:** o cenário acima (E3 sem CVE e notas CVSS 10.0 e 8.0) é o do teste automatizado `test_cenario_resolvido_a_mao`. O seed `base_ativos.json` usado no dashboard é diferente (o roteador `103` possui `CVE-2023-38606`), e as notas CVSS vêm do cache `cves_salvas.json`/NVD — CVEs sem nota usam o valor padrão **7.5**. Por isso os números do dashboard ao vivo não coincidem com 15.5 / 10.0 / 3.1. Com o seed e sem cache: $b = [9.375,\ 9.375,\ 8.25]$ e $x = [12.1875,\ 9.375,\ 10.6875]$.
>
> **Matriz não invertível:** pela API a matriz $(I - A)$ é sempre invertível (soma de cada linha de $A$ < 1). Se o JSON for editado manualmente e gerar uma matriz singular, o backend não resolve o sistema, responde `sucesso: false` com a mensagem de erro e o dashboard exibe um aviso ao usuário (coberto por `test_matriz_nao_invertivel_gera_aviso_e_nao_resolve`).

---

## 🚀 Como Executar

### 1. Execução no Container Docker (Ambiente 24 Horas)
Para construir a imagem e iniciar o serviço daemon com reinício automático:
```bash
docker compose up -d --build
```

#### 🔐 Login e senha do `admin`
O arquivo de usuários (`data/usuarios.json`) **não é versionado**. Na primeira execução (volume vazio) a conta `admin` é criada automaticamente:

* **Definindo a senha na subida** (recomendado; senha ≥ 8 caracteres com letra e número):
  ```bash
  # Linux / servidor
  ADMIN_INITIAL_PASSWORD='SuaSenha123' docker compose up -d --build
  # Windows PowerShell
  $env:ADMIN_INITIAL_PASSWORD = "SuaSenha123"; docker compose up -d --build
  ```
* **Sem definir**, uma senha aleatória é gerada e impressa no log:
  ```bash
  docker logs trab02_2026_2_12621cbs218 2>&1 | grep "senha gerada"      # Linux
  docker logs trab02_2026_2_12621cbs218 2>&1 | findstr "senha gerada"   # Windows
  ```
* **Esqueceu a senha** (sem perder os ativos): remova só o arquivo de usuários e reinicie; a variável acima (ou uma nova senha no log) volta a valer.
  ```bash
  docker exec trab02_2026_2_12621cbs218 rm /app/data/usuarios.json
  docker restart trab02_2026_2_12621cbs218
  ```
* Se o volume já existe (`trab02_2026_2_12621cbs218_data`), a senha anterior é mantida — `ADMIN_INITIAL_PASSWORD` só vale na criação do arquivo.

Acesse o Dashboard Web e as APIs em:
* **Dashboard Web:** `http://localhost:2218/` (ou `http://10.0.99.150:2218/` no servidor da UFU)
* **Healthcheck:** `http://localhost:2218/api/health`
* **API de Risco (JSON):** `http://localhost:2218/api/risco`
* **API de Ativos (JSON):** `http://localhost:2218/api/ativos`

Para acompanhar os logs de auditoria contínua em tempo real:
```bash
docker logs -f trab02_2026_2_12621cbs218
```

Para verificar o status do healthcheck e uptime:
```bash
docker ps --filter "name=trab02_2026_2_12621cbs218"
```

### 2. Implantação no Servidor UFU (`10.0.99.150`)
1. Acesse o servidor via SSH com a sua matrícula:
   ```bash
   ssh 12621CBS218@10.0.99.150
   ```
2. Clone o repositório do projeto:
   ```bash
   git clone https://github.com/yasmin7yagami/primeiro_projeto.git
   cd primeiro_projeto
   ```
3. Inicie o container em background:
   ```bash
   docker compose up -d --build
   ```
4. A aplicação ficará acessível na rede interna da faculdade em `http://10.0.99.150:2218/`.

### 3. Execução dos Testes Automatizados (Pytest)
```bash
pytest tests/ -v
```

### 4. Execução Local Direta (Sem Docker)
```bash
python app_server.py
```
Acesse localmente em `http://localhost:8000/`.

---

## 🏛️ Estrutura Arquitetural do Repositório

```text
primeiro_projeto/
├── app_server.py             # Servidor HTTP REST e Daemon Monitor 24h
├── config.py                 # Configurações globais e resolução de diretório data/
├── models.py                 # Classes POO: Equipamento, Servidor, Roteador, etc.
├── utils.py                  # Sanitização e validações
├── base_ativos.json          # Seed inicial da persistência em Array JSON
├── compose.yaml              # Projeto Compose padronizado (trab02_2026_2_12621cbs218)
├── Dockerfile                # Imagem Docker não-root com healthcheck em Python
├── requirements.txt          # Dependências mínimas de produção
├── requirements-dev.txt      # Dependências de testes automatizados (Pytest)
│
├── data/                     # Diretório de persistência montado no volume Docker
│   ├── base_ativos.json      # Base de dados ativa
│   ├── usuarios.json         # (gerado em runtime, NÃO versionado) credenciais com hash PBKDF2-SHA256
│   ├── cves_salvas.json      # (gerado em runtime) cache local de CVEs/CVSS consultadas na NVD
│   └── auditoria.jsonl       # (gerado em runtime, NÃO versionado) trilha de auditoria
│
├── repositories/             # Padrão Repository
│   ├── base_repository.py    # Interface abstrata IAtivoRepository
│   ├── json_repository.py    # Persistência atômica em Array JSON
│   └── memory_repository.py  # Repositório em memória para testes
│
├── services/                 # Regras de Negócio e Serviços
│   ├── risco_service.py      # Álgebra Linear: M, v, b, A, (I-A)x=b
│   ├── asset_service.py      # Gestão de inventário e validações
│   ├── auth_service.py       # Gestão de usuários, senhas, sessões e rate-limit de login
│   ├── audit_service.py      # Trilha de auditoria (auditoria.jsonl)
│   └── cve_service.py        # Integração e consulta de CVEs
│
├── strategies/               # Padrão Strategy
│   └── ordenacao_strategy.py # Ordenação por ID, Hostname e Criticidade
│
├── web/                      # Interface Web SPA Nativa (Frontend Dark Neon)
│   ├── index.html            # Estrutura SPA com modais e dashboard
│   ├── style.css             # Estilização responsiva
│   └── app.js                # Lógica cliente assíncrona (Fetch API)
│
└── tests/                    # Suíte de Testes Automatizados (Pytest)
    ├── conftest.py           # Fixtures de teste
    ├── test_models.py        # Testes de POO e Herança
    ├── test_repository.py    # Testes de persistência em lista JSON
    ├── test_analise_risco.py # Validação do modelo linear e invertibilidade
    ├── test_service.py       # Testes de serviços
    ├── test_cve_service.py   # Testes de consulta NVD, fallback CVSS e TTL de cache
    ├── test_security_and_validations.py # Validações, autenticação, path traversal, rate-limit, API de risco
    └── test_strategies.py   # Testes do padrão Strategy
```
