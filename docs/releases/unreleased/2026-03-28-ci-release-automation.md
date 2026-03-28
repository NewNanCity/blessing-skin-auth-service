---
type: chore
scope: ci
audience: developer
summary: 增加基于 Git tag 的自动打包发布流程并准备 0.1.2 发版元数据
breaking: false
demo_ready: false
tests:
  - "php -r \"echo json_decode(file_get_contents('package.json'), true)['version'];\""
  - "php -l routes.php"
artifacts:
  - "package.json"
  - ".github/workflows/release.yml"
  - "README.md"
  - "TODO.md"
---

## What changed

将插件版本从 `0.1.1` 提升到 `0.1.2`，并新增 GitHub Actions 发布工作流。  
工作流会在推送 `v*` tag 时校验 tag 与 `package.json` 中的版本是否一致，然后构建 `blessing-skin-auth-service-<version>.zip` 并自动上传到 GitHub Release。

## Why it matters

之前仓库缺少自动发版能力，发布包的内容和命名都依赖手工操作，容易漏文件或打出不一致的版本。  
现在至少把版本、归档文件名和 Release 产物统一起来，减少人工发布失误。

## Demo posture / limitations

本轮 release 说明会明确写出“已完成语法检查，但未经过完整宿主回归测试”，并引导用户通过 issue 提供环境信息和日志。  
自动打包时额外包含了 `package.json`，因为这是 Blessing Skin 插件识别所需的元数据文件，缺失时发布包可能无法正常安装。
