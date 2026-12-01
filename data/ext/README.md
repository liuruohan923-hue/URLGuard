# 成员 2 扩充开发数据

本快照包含 **1,353 条公开来源的正常对照 URL**，标签均为 `0`。主 CSV 只有 `url,label` 两列。同名的 `_pages.csv` 按相同顺序记录网站组、页面类型、来源、可用的观测日期和非 `www` 子域名标记。

| 文件 | URL | 网站组 | 首页 | 登录页 | 改密码页 | 未细分内页 |
|---|---:|---:|---:|---:|---:|---:|
| [train_ext.csv](train_ext.csv) | 1,008 | 678 | 212 | 271 | 454 | 71 |
| [val_ext.csv](val_ext.csv) | 345 | 226 | 71 | 99 | 154 | 21 |

按可注册域名整组划分，固定种子 `20261128`。两份扩充开发集之间的网站组交集为 0，与组内原 `train.csv`、`val.csv` 的网站组交集也为 0。原封存测试集的交集仍待成员 3 复核。两个测试集由成员 3 保管。文件校验值与域名规则版本见 [开发数据清单](development_manifest.json)。

## 来源与变换

- 首页及登录页来自 Jannett 等的 SSO-Monitor。选择同域名组下有归档识别证据的首页与登录页，保留 2023 年观测日期。当前可达性待复核。[SSO-Monitor 数据与引用](https://sso-monitor.me/list) · [论文](https://arxiv.org/abs/2302.01024)
- 改密码页来自 Apple Password Manager Resources。按目标 URL 去重并标为 `change_password`。保留了 Apple 的 MIT 许可通知。[固定版本](https://github.com/apple/password-manager-resources/blob/d21740609294a398b5d11f9bd607dcdc17085a9d/quirks/change-password-URLs.json) · [许可](Apple-LICENSE.md)
- 未细分内页来自 Potpelwar、Kulkarni 和 Waghmare 的 LegitPhish v2，采用 CC BY 4.0。提取作者标为正常的非根路径 URL，转为本项目的标签口径，每个网站组保留一条。具体页面类型记录为 `non_root_untyped`。[原始数据](https://doi.org/10.17632/hx4m73v2sf.2) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

[成员 2 训练方案](../../docs/member2-training-plan.md)
