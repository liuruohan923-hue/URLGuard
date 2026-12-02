# URLGuard 检测面板

从仓库根目录启动本地服务，再打开 [URLGuard 检测面板](http://127.0.0.1:8765/)。

```bash
.venv/bin/python -m dashboard.server
```

使用 Python 3.11 和 `requirements-models.txt`。如果还没有虚拟环境，可以先运行以下命令。

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements-models.txt
```

在网址输入框下选择检测模式。

- **三方法投票**默认选择人工规则 v2、逻辑回归 v3、随机森林 v3。每种方法均可选 v1 至 v3，使用原配置或模型保存阈值。至少两种方法判为钓鱼时，综合判定为「疑似钓鱼」。
- **随机森林 + 人工规则**和**逻辑回归 + 人工规则**使用实验看板当前的 v3 模型、规则和阈值。双方达到普通阈值，或任一方达到高阈值时自动报警。单方普通命中标为「存疑待复核」，双方均未命中标为「低风险」。

混合模式的普通阈值为随机森林约 0.4768、逻辑回归约 0.4814，规则 20 分。高阈值为 AI 分数 0.80、规则 60 分。服务按完整精度判定，并校验实验记录对应的模型与规则。投票模式的人工规则 v3 使用另存的 30 分校准阈值。[混合模式实验记录](../reports/dashboard-detection-metrics.json) · [投票模式 Rule-v3 校准记录](../reports/rule-v3-calibration.json)

URL 特征拆解显示项目原有的 16 项特征。红色代表当前所选人工规则的命中片段，琥珀色代表单独观察到的可疑线索。选中特征可以定位相关字符。长度类规则的命中通过特征值标出，可点击定位整个对应区段。点击历史记录可重看保存的模式、判定和版本组合。记录保存在当前浏览器，检测只分析 URL 字符串。

## 模型文件

训练产物位于 Git 忽略的 `data/` 中。团队成员可从已有训练输出或组内交接包复制以下目录及各自的 `run_metrics.json`。

- `data/member2-v1/results/` 中的 `logistic_regression.joblib` 与 `random_forest.joblib`
- `data/member2-v2/logistic-regression/` 中的 `logistic_regression_v2.joblib`
- `data/member2-v2/provisional/` 中的 `random_forest_v2.joblib`
- `data/member2-v3/mixed-run/` 中的 `logistic_regression_v3.joblib` 与 `random_forest_v3.joblib`

服务启动时会校验模型文件的 SHA-256 和保存的阈值。请使用可信的组内模型文件。可用 `--data-dir` 指定保持上述结构的其他本地数据目录，也可用 `--port` 修改监听端口。
