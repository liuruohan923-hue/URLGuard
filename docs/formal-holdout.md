# URLGuard 封存核验

当前完成了扩充封存集 `test_ext.csv` 的隔离审计与固定阈值评分。原始封存集 `test.csv` 等待取得原件，因此其钓鱼检出率、正常误报率以及两份封存集间的交叉核验仍待完成。

## 冻结与隔离

2026 年 12 月 2 日，按主分支提交 `68a85bb` 冻结九个单方法与两个 v3 混合方案。模型、规则、阈值和开发文件的校验值保存在[冻结方案](../reports/formal-holdout-freeze.json)。评分使用已选阈值。

扩充封存集含 341 条正常网址、227 个网站组。页面分布为首页 71、登录页 93、改密码页 154、其他内页 23。按固定公共后缀表检查，与原始开发、扩充开发、混合开发和外部验证的七个 CSV 分别比较，原始 URL、规范化 URL 和网站组的交集均为 0。

## 扩充封存结果

| 版本 | 人工规则误报 | 随机森林误报 | 逻辑回归误报 |
|---|---:|---:|---:|
| v1 | 14/341（4.11%） | 289/341（84.75%） | 255/341（74.78%） |
| v2 | 1/341（0.29%） | 28/341（8.21%） | 8/341（2.35%） |
| v3 | 1/341（0.29%） | 24/341（7.04%） | 18/341（5.28%） |

| v3 混合策略 | 自动误报 | 存疑复核 | 低风险 |
|---|---:|---:|---:|
| 随机森林＋人工规则 | 4/341（1.17%） | 20/341 | 317/341 |
| 逻辑回归＋人工规则 | 0/341（0.00%） | 19/341 | 322/341 |

扩充封存集全部是正常网址，适用于测量误报和复核量。钓鱼检出率由原始封存集计算。[分组结果和审计记录](../reports/formal-holdout-extension.json)

## 成员 3 复核入口

在包含开发数据和已训练模型的完整项目包中执行。扩充封存 CSV 与页面元数据由成员 3 单独提供。数据审计复用原采集脚本内的域名分组器，因此运行本节前需另装 PyArrow。

```sh
.venv/bin/python -m pip install pyarrow
.venv/bin/python -m src_ml.evaluate_holdouts \
  --freeze reports/formal-holdout-freeze.json \
  --psl docs/数据来源/public_suffix_list.dat \
  --extension /path/to/test_ext.csv \
  --extension-pages /path/to/test_ext_pages.csv \
  --original /path/to/test.csv \
  --output formal_holdout_results.json
```

取得原始数据的分割清单后，可同时传入 `--original-sha256` 核对校验值。评估器会先检查网站组隔离，再输出汇总结果。只复核扩充封存集时省略 `--original`。
