# BlessingSkinOAuth

Blessing Skin 插件，为宿主提供 OAuth 2.0、OIDC 与 SAML 身份能力；技术栈为 PHP、Laravel 风格插件 API、Twig、原生前端脚本。

## 目录

- `src/`: 控制器、模型、服务
- `views/`: Twig 视图
- `assets/`: 前端脚本
- `docs/`: 宿主文档与项目补充文档

## 开发

- PHP 依赖：`composer install`
- 前端依赖：`npm install`
- 当前仓库未提供明确的测试/静态检查脚本

## 架构

- 插件生命周期与路由注册见 [docs/blessingskin-server-docs/bootstrap.md](docs/blessingskin-server-docs/bootstrap.md)
- 宿主路由与中间件约束见 [docs/blessingskin-server-docs/route.md](docs/blessingskin-server-docs/route.md)
- 本轮 review 结论见 [docs/reviews/2026-03-28-review.md](docs/reviews/2026-03-28-review.md)

## 规范

- 宿主表单、配置、前端请求约定分别见 [docs/blessingskin-server-docs/form.md](docs/blessingskin-server-docs/form.md)、[docs/blessingskin-server-docs/option.md](docs/blessingskin-server-docs/option.md)、[docs/blessingskin-server-docs/fetch.md](docs/blessingskin-server-docs/fetch.md)
- 当前开发重点：收口协议兼容与安全修复，并评估是否需要引入自定义 scope 模型
