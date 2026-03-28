---
type: fix
scope: runtime
audience: developer
summary: 显式为外部协议 POST 端点配置按路由 CSRF 豁免
breaking: false
demo_ready: false
tests:
  - "php -l routes.php"
artifacts:
  - "routes.php"
  - "TODO.md"
---

## What changed

将 `/oauth/token` 从原有 OAuth 路由组中拆出，并继续保留 `web` 中间件，同时显式移除 `VerifyCsrfToken`。  
对 `/saml/acs` 和 `/saml/slo` 的 POST 路由也添加了同样的按路由 CSRF 豁免，避免继续依赖宿主环境中的隐式配置。

## Why it matters

这三个端点的请求方分别是 OAuth 客户端和外部 IdP，它们本来就不应持有 Blessing Skin 的站内 CSRF token。  
显式豁免后，协议链路行为由插件自身定义，不再把可用性建立在宿主默认配置是否刚好兼容上。

## Demo posture / limitations

这轮只处理了外部协议 POST 端点，授权确认页仍走正常表单 CSRF 流程。  
当前验证仅覆盖 PHP 语法；是否在目标 Blessing Skin 运行时完整支持 `withoutMiddleware`，仍建议在真实宿主里走一遍 OAuth token exchange 与 SAML ACS/SLO 回调。
