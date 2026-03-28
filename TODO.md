# TODO

## 当前任务

- [x] 阅读插件代码、`README.md` 与现有宿主开发文档
- [x] 完成第一轮代码 review，定位 OAuth/OIDC/SAML 关键风险
- [x] 复核 `docs/blessingskin-server-docs`，确认宿主约束后重新审视结论
- [x] 将 review 结论写入项目文档
- [x] 补充本轮 release entry
- [x] 根据 Blessing Skin 6.0.2 补充信息复核前端事件、表结构和 scope 能力边界
- [x] 修复授权确认表单 CSRF
- [x] 修复客户端表结构兼容层与客户端查询逻辑
- [x] 修复 SAML `client_id` 查找和开放重定向
- [x] 修复撤销授权时 refresh token 未撤销
- [x] 修复 `client_secret_basic`
- [x] 修复 refresh 流 nonce 继承
- [x] 修复 `str_random()` 兼容性
- [x] 显式收口外部 POST 端点的 CSRF 豁免策略
- [x] 升级插件版本并准备本轮发版元数据
- [x] 增加 GitHub Actions 自动打包发布流程
- [x] 完成本轮验证与 release 条目更新

## 已确认问题

- [x] OAuth 授权确认表单缺少 CSRF；`/oauth/token`、`/saml/acs`、`/saml/slo` 已显式按路由豁免 CSRF
- [x] SAML 登录入口使用数据库主键 `id` 查客户端，而 OAuth 对外契约使用 `client_id`
- [x] 用户撤销授权时未同步撤销 refresh token
- [x] OIDC discovery 声明支持 `client_secret_basic`，但 token 端点未实现
- [x] `str_random()` 已在 Blessing Skin v5 迁移文档中标为移除，但 `SamlService` 仍在使用
- [x] `oauth_clients` 表结构与 Laravel Passport 风格字段不兼容，已出现 `Unknown column 'secret'` 实际报错
- [x] `assets/clients.js` 依赖 `mounted` 事件注册，但宿主文档明确非 Vue 页面不会触发该事件
- [x] 当前插件没有自定义 scope 注册与资源服务器建模能力

## 暂缓项

- [ ] 未直接修改实现；当前仅完成文档化与 review
- [ ] 未运行自动化测试：仓库内未发现现成测试用例与明确测试命令
- [ ] 本轮发布仍未经过完整宿主回归测试，发布说明需明确并引导通过 issue 反馈
- [ ] 是否引入“自定义 scope / 多资源服务器授权模型”仍待产品决策，不作为当前缺陷修复的一部分
