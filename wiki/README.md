# mousekey wiki

本目录是飞书知识空间「oklinux 运维知识库」中 mousekey 相关文档的本地镜像，方便在仓库里直接查、也方便 git diff 看知识库变更。**内容以飞书原文为准**，本地文件由脚本同步生成，不要手改。

| 文件 | 飞书原文 | 内容 |
| --- | --- | --- |
| `mousekey-开发与运维经验.md` | https://my.feishu.cn/docx/K2LQdtyKVosIqVxO6izcsT2Unbf | 定位与历史、三种注入后端、手机端页面、认证、agent 接口、aiport、安装与自启、踩坑、提交链、othertools 目录划分 |

## 同步

在装有 lark-cli 并已登录的机器上执行：

```sh
lark-cli docs +fetch --doc K2LQdtyKVosIqVxO6izcsT2Unbf \
  --as user --doc-format markdown --scope full
```

把返回 JSON 里 `data.document.content` 落到对应 `.md`，首部补上原文链接与同步日期即可。
