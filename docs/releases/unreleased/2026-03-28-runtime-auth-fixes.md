---
type: fix
scope: runtime
audience: developer
summary: 修复 OAuth 客户端兼容层、授权撤销链路和 OIDC/SAML 关键协议问题
breaking: false
demo_ready: false
tests:
  - "php -l callbacks.php"
  - "php -l src/Client.php"
  - "php -l src/RefreshToken.php"
  - "php -l src/Controllers/UserController.php"
  - "php -l src/Controllers/SamlController.php"
  - "php -l src/Controllers/OAuthController.php"
  - "php -l src/SamlService.php"
artifacts:
  - "callbacks.php"
  - "src/Client.php"
  - "src/RefreshToken.php"
  - "src/Controllers/OAuthController.php"
  - "src/Controllers/SamlController.php"
  - "src/Controllers/UserController.php"
  - "src/SamlService.php"
  - "views/oauth/authorize.twig"
---

## What changed

为 OAuth 客户端表增加了 Passport 风格字段兼容层，并在模型中统一了 `client_id` / `id`、`client_secret` / `secret`、`redirect_uri` / `redirect` 的读写与查询逻辑。  
同时修复了授权确认页缺少 CSRF、SAML 使用错误客户端标识、撤销授权未连带撤销 refresh token、token 端点未支持 `client_secret_basic`、refresh 流错误回查 nonce，以及 SAML 自动注册仍使用 `str_random()` 的问题。

## Why it matters

这批修改直接覆盖了当前最影响可用性的协议缺陷和宿主兼容性问题。  
尤其是 `oauth_clients` 的同名表兼容、授权撤销链路闭合和 `client_secret_basic` 支持，都会直接影响真实部署环境里的登录、换 token 和客户端管理。

## Demo posture / limitations

这轮没有实现“自定义 scope 注册 / 多资源服务器授权模型”，因此服务 A 申请服务 B 自定义 scope 的能力仍不存在。  
此外，`callbacks.php` 中的表结构兼容 SQL 对 MySQL/MariaDB 做了显式空值调整；若目标部署不是这类数据库，还需要在对应环境补充一轮实测。
