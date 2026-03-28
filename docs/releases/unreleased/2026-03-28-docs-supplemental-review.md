---
type: docs
scope: docs
audience: developer
summary: 根据 Blessing Skin 6.0.2 实测补充前端事件、表结构冲突和 scope 能力边界
breaking: false
demo_ready: false
tests:
  - "未运行自动化测试；根据用户提供日志与宿主文档进行二次静态复核"
artifacts:
  - "TODO.md"
  - "docs/reviews/2026-03-28-review.md"
  - "docs/releases/unreleased/2026-03-28-docs-supplemental-review.md"
---

## What changed

在既有 review 基础上，补充了 Blessing Skin 6.0.2 下的三个关键事实。  
客户端管理页依赖的 `mounted` 事件不会在非 Vue 页面触发；`oauth_clients` 与 Passport 风格 schema 发生同名表冲突；当前插件只支持固定三种 scope，不能承担多资源服务器 scope 注册。

## Why it matters

这些补充把若干“高风险推断”提升为“已有实测证据”的问题。  
尤其是按钮无响应和 `Unknown column 'secret'`，已经足以直接指导下一轮修复优先级。

## Demo posture / limitations

这次仍然只是文档更新，不代表运行时代码已经修复。  
关于 `/oauth/token`、`/saml/acs` 是否在当前部署必然触发 CSRF 错误，仍需以宿主真实中间件配置为准；当前只保留为存在隐藏依赖的兼容风险。
