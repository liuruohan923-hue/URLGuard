# URLGuard

课程研究项目。人工规则、随机森林和字符 TF-IDF 逻辑回归都在本地分析 URL 字符串。训练实验记录了三类方法的 v1 至 v3，以及两组 AI 与人工规则的 v3 三档混合判定。

## 当前进度

- [训练看板](docs/training-dashboard.html)汇总初始钓鱼组、页面细分组和混合验证组，也展示两组 v3 混合判定。下载 HTML 后可直接在浏览器打开。
- [v3 实验记录](docs/member2-v3-results.md)和[汇总指标](reports/dashboard-detection-metrics.json)记录阈值、单方法和混合结果，以及复现命令。
- [封存核验](docs/formal-holdout.md)记录已完成的扩充封存集误报与待核验的原始测试集。
- [单网址检测面板](dashboard/README.md)可切换三方法投票或两种 v3 混合模式，并显示对应分数、判定、人工规则线索及本地历史。
- [v2 开发验证记录](docs/member2-v2-results.md)包含模型和规则改动、验证结果及复现命令。
- [扩充数据说明](data/ext/README.md)记录已纳入开发的正常页面及数据来源。扩充快照仍待成员 3 核对与封存测试集的域名隔离。

下文的规则检测示例使用 Rule-v1 的默认配置。

设计原则：

| 原则 | 做法 |
|------|------|
| 透明 | 条件、权重、解释文本全部写在 `config/rules_config.yaml` |
| 可解释 | `detect(url)` 返回 `triggered_rules[]`（规则名、权重、观察值、中文说明） |
| 可复现 | 无随机数、无网络请求；固定配置则同一 URL 分数不变 |
| 数据可替换 | 读文件（`data_loader.py`）与打分（`detector.py`）解耦 |

## 环境搭建

基础要求为 **Python 3.10+**。使用进度包里的模型或复现当前结果时，建议使用 Python 3.11，并从 `requirements-models.txt` 安装训练时的核心依赖版本。

```bash
git clone <本仓库 URL>
cd URLGuard

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

python --version                   # 确认不是系统里的旧 Anaconda Python
pip install -r requirements.txt
python -c "import pandas, sklearn, yaml, numpy; print('ok')"
```

虚拟环境目录 `.venv/` 已写入 `.gitignore`，不要提交。macOS 上若 `python` 指向 3.6 一类旧解释器，一律用上面激活后的 `.venv`。

## 项目结构

```
URLGuard/
├── src/
│   ├── features.py      # 特征提取：每个特征一个函数
│   ├── rules.py         # 规则匹配与加权求和
│   ├── detector.py      # URL → {score, label, triggered_rules}
│   ├── data_loader.py   # 只负责读 CSV、归一化列名与标签
│   └── evaluate.py      # Accuracy / Precision / Recall / F1 / FPR
├── config/
│   ├── rules_config.yaml
│   ├── brands.txt
│   ├── suspicious_tlds.txt
│   ├── url_shorteners.txt
│   └── suspicious_keywords.txt
├── data/                # 组内数据与已发布的扩充开发集
├── tests/
├── requirements.txt
└── README.md
```

## 特征表

全部特征只看 URL 字符串。品牌、可疑 TLD、缩短服务、关键词从 `config/*.txt` 加载。

| 名称 | 含义 | 类型 |
|------|------|------|
| `url_length` | 原始 URL（去掉首尾空白）的字符数，不因补全 scheme 而变长 | int |
| `domain_length` | 主机名长度（不含端口） | int |
| `path_length` | 路径长度 | int |
| `subdomain_count` | 子域层数；对 `co.uk` 等复合后缀做启发式；IP 主机为 0 | int |
| `host_is_ip` | 主机名是否为 IPv4 / IPv6 | bool |
| `at_symbol_count` | 全文 `'@'` 出现次数 | int |
| `hyphen_count` | 全文 `'-'` 出现次数 | int |
| `double_slash_after_scheme` | 去掉第一个 `://` 之后是否还有 `//` | bool |
| `suspicious_keyword_hits` | 命中的可疑关键词个数（login、verify、account 等，去重） | int |
| `brand_mismatch` | URL 含品牌词，但注册域名二级标签不是该品牌（如含 paypal 却不是 paypal.com） | bool |
| `digit_ratio` | 数字字符占比，范围 [0, 1] | float |
| `has_suspicious_tld` | TLD 是否在 `suspicious_tlds.txt`（如 .tk / .xyz / .top） | bool |
| `is_url_shortener` | 主机是否为已知缩短服务（bit.ly、tinyurl.com 等） | bool |
| `uses_https` | scheme 是否为 https | bool |
| `https_in_hostname_anomaly` | 主机名本身含有 `https` 子串（scheme 不算） | bool |

无 scheme 的输入会按 `http://` 补全后再解析。品牌匹配使用简易可注册域名启发式，**不是完整 Public Suffix List**；IDN / punycode 未特殊处理。报告中应写明这两点局限。

## 规则与权重说明

分数为所有**已触发且 `enabled: true`** 的规则权重之和。阈值 \(\tau = 50\)：score ≥ 50 判为 `phishing`，否则 `legitimate`。

当前权重是文献常见信号上的**经验初值**，要用真实 CSV 再调。不要把 `--demo` 上的满分写进正式结果表。

| 规则名 | 条件 | 权重 | 说明 |
|--------|------|------|------|
| `ip_host` | `host_is_ip` 为真 | 30 | IP 作主机，隐藏真实域名 |
| `at_symbol` | `@` ≥ 1 | 25 | `user@host` 把真实域名伪装成用户信息 |
| `brand_spoof` | `brand_mismatch` 为真 | 30 | 品牌词与官网域名不一致 |
| `extra_double_slash` | scheme 后再现 `//` | 20 | 路径中嵌入伪装域名 |
| `suspicious_tld` | 高滥用 TLD | 20 | 廉价 / 高滥用顶级域 |
| `https_in_hostname` | 主机名含 `https` | 20 | 伪造安全连接观感 |
| `url_shortener` | 缩短服务主机 | 15 | 真实跳转被隐藏；单独出现通常不够阈值 |
| `no_https` | 未使用 HTTPS | 10 | 凭证页缺少传输加密 |
| `long_url` | 长度 > 75 | 10 | 长链接拼接参数或伪装路径 |
| `long_domain` | 主机名 > 30 | 10 | 堆叠品牌词或随机字符 |
| `long_path` | 路径 > 50 | 8 | 嵌入仿冒子路径 |
| `many_subdomains` | 子域 ≥ 3 | 15 | `brand.login.evil.tld` 一类伪装 |
| `many_hyphens` | `-` ≥ 3 | 10 | `pay-pal-secure` 类拼写 |
| `suspicious_keywords` | 关键词命中 ≥ 2 | 12 | 凭证 / 账户类词堆叠 |
| `high_digit_ratio` | 数字占比 > 0.20 | 10 | 随机 ID 或 IP 字面量 |

调参只改 `config/`，不必改 Python：

- `rules_config.yaml`：`threshold`、`weight`、`op` / `value`、`when`
- 某条规则设 `enabled: false` 即可消融
- 品牌 / TLD / 缩短服务 / 关键词改对应 `.txt`（`#` 开头为注释）

布尔特征用 `when: true|false`；数值特征用 `op` + `value`（`>`、`>=`、`<`、`<=`、`==`、`!=`）。

## 可解释性输出示例

```bash
python -m src.detector "http://192.168.1.1/paypal-login.verify-account.tk/"
```

```
URL:        http://192.168.1.1/paypal-login.verify-account.tk/
Score:      82.0  (threshold = 50.0)
Label:      phishing

Triggered rules (4):
  [+30] ip_host
        主机名为 IP 地址，钓鱼站点常用此方式隐藏真实域名
        host_is_ip = True
  [+30] brand_spoof
        URL 含知名品牌词，但注册域名不是该品牌官网
        brand_mismatch = True
  [+10] no_https
        未使用 HTTPS，凭证类页面缺少传输加密
        uses_https = False
  [+12] suspicious_keywords
        出现不少于 2 个凭证/账户类关键词（login、verify、account 等）
        suspicious_keyword_hits = 3
```

30 + 30 + 10 + 12 = 82 ≥ 50，故为 phishing。对照：

```bash
python -m src.detector "https://example.com/"
```

分数为 0，无规则触发，判定 `legitimate`。机器可读输出加 `--json`。

报告应同时给出**指标**和**典型误报 / 漏报的触发规则列表**，而不是只报 Accuracy。这是本 baseline 相对黑盒模型的对照点。

## 数据格式要求

组内主数据集通过小组渠道共享，下载后放到 `data/`。本仓库的 [扩充开发集](data/ext/README.md) 提供公开来源的正常训练和验证对照。[成员 2 训练方案](docs/member2-training-plan.md) 说明 AI-v1、AI-v2 和冻结评估的步骤。

最低格式：

```csv
url,label
https://www.paypal.com/signin,legitimate
http://paypal-secure.xyz/login,phishing
```

| 列 | 要求 |
|----|------|
| URL 列 | 列名 `url`，也接受 `link` / `uri` / `href` |
| 标签列 | 列名 `label`，也接受 `class` / `y` / `target` / `type` |
| 正类 | `phishing`（大小写不敏感）；也接受 `1` / `malicious` / `phish` |
| 负类 | `legitimate`；也接受 `0` / `benign` / `legit` |

评估正类 = phishing。FPR = FP / (FP + TN)，负类为 legitimate。

`--demo` 内置 10 条手写夹具（5 条正规站点 + 5 条拼出的高信号形态），只用于打通流水线，**不能当作实验语料引用**。

## 复现步骤

在已激活的 `.venv` 中：

```bash
# 1. 单元测试
python -m unittest discover -s tests -v

# 2. 单条检测
python -m src.detector "http://example.com/login"

# 3. 无真实数据时的流水线自检
python src/evaluate.py --demo

# 4. 真实 CSV（组员数据就位后；文件不存在会提示并用退出码 2）
python src/evaluate.py data/dataset.csv
python src/evaluate.py data/dataset.csv --show-rows
```

指标：Accuracy、Precision、Recall、F1、FPR。换权重后重复第 4 步即可对比，无需改代码。指定规则文件：

```bash
python -m src.detector "https://example.com/" --config config/rules_config.yaml
python src/evaluate.py data/dataset.csv --config config/rules_config.yaml
```

## 组员分工与协作规范

本仓库对应规则 baseline；**数据集由成员3 提供，本仓库不编造语料**。

| 工作包 | 负责人 | 交付 |
|--------|--------|------|
| 规则-based baseline（本仓库） | 成员1 | URL 特征、YAML 规则引擎、可解释 CLI、评估脚本、单元测试 |
| 数据集 | 成员3 | 标注 CSV（`url`,`label`）、来源说明、训练/验证/测试划分 |
| AI / 学习式方法 | 成员2 | 与 baseline **同一测试集**上的模型、指标、误差分析 |
| 实验对比与报告 | 成员5（成员4 协作文献部分） | 指标对比、规则触发案例、局限说明 |

接口约定：

1. 检测保持 `detect(url) → {score, label, triggered_rules}`，其它模块不要去解析 YAML。
2. 换数据集只改 CSV 路径，不要把读文件写进 `features.py` / `rules.py`。
3. 调参只改 `config/`，报告中记录最终 `threshold` 与权重。
4. `--demo` 满分不写入正式结果表。

### Git 分支约定

| 分支 | 用途 | 谁合入 |
|------|------|--------|
| `main` | 可运行的稳定代码；作业提交与复现以该分支为准 | 经 PR，禁止直接 force push |
| `feat/<主题>` | 新功能，如 `feat/features`、`feat/evaluate` | PR → `main` |
| `fix/<主题>` | 缺陷修复 | PR → `main` |
| `exp/<主题>` | 只改 `config/` 的调参实验，如 `exp/threshold-45` | 可保留，合并前在 PR 里写清指标变化 |
| `data/docs` | 数据集说明、划分协议（**不含**大体量 CSV） | PR → `main` |

命名与提交：

- 从最新 `main` 拉分支，不要在别人的 `feat/*` 上叠功能。
- 提交信息用祈使句说明动机，例如 `Add URL length and IP-host features`，不要 `update` / `fix stuff`。
- 一次 PR 只做一件事：改特征、改规则、改评估脚本分开提。
- `main` 合入前至少本地通过：`python -m unittest discover -s tests -v` 以及 `python src/evaluate.py --demo`。

不要提交：

- `.venv/`、`__pycache__/`、`.DS_Store`
- 组内主数据、封存测试集和原始语料压缩包使用组内渠道共享。公开的正常扩充开发集可按 `.gitignore` 中明确列出的文件提交。
- API Key、账号、未授权的活体钓鱼样本若课程有合规要求则按课程规定处理

AI 方法建议另开目录（如 `src_ml/`）或独立仓库，避免和规则引擎缠在同一个提交里。若放在本仓库，使用 `feat/ml-<模型>` 分支，评估仍调用同一 `data_loader.py` 读测试集。

## 许可与范围

课程作业代码。只使用 URL 字面特征，**不会请求目标网站**。请勿用于未授权扫描或攻击。
