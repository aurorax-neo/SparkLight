# Changelog

本项目所有重要变更均记录于此文件。
格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.1] - 2026-12-08

### 🐛 Bug Fixes
- 修复 Web 身份 Token 续期（`/passport/token/beat/web/`）因未剥离 4 字节小端 IEEE CRC32 校验尾部及误判 3 号轮转元数据字段导致的续期必败问题
- 修复 `persist_im_session` 未同步更新 `account_native_sessions` 以及 10 分钟原生巡检回滚已续期 `sid_guard` 的双表覆盖问题
- 修复抖音 `/passport/*` 滑动续签 `sid_guard` 叠加 `ensure_guard_bound` 无效换票污染内存 Cookie 引发的 `SESSION_UNCONFIRMED` 续火花中断问题
- 将 Guard 票据本地最大保守有效期对齐至 180 天，避免滚动续期会话在 30 天处提前失效

## [0.1.0] - 2026-11-12

### 🚀 Features
- 纯 Rust 实现抖音多账号隔离调度、App 原生二维码登录、短信验证码登录与官方原生会话导入 (`native_session_import`)
- 实现 Scheme A 全链签名体系与 P-256 Guard 票据持久化，支持单聊与群聊每日自动及手动续火花
- 接入 iTab 每日一言随机接口，支持模板变量组合、多候选随机抽取、自定义模板编辑与批量应用
- 支持目标火花状态与今日互动状态并发刷新，内置轻量 React + TailwindCSS 控制台
- 全栈与容器统一采用北京时间 (`Asia/Shanghai`, `UTC+8`)，支持全局与账号级 Bark 静默/异常告警策略

### 🐛 Bug Fixes
- 修复手动操作误触发 Bark 通知及未确认消息历史误判导致的状态覆盖问题
- 修复重复默认模板高亮与续火花目标列表宽屏布局遮挡问题

### 🧰 Maintenance
- 接入双模 Docker 构建（`Dockerfile` 与 `Dockerfile.release`）及 GitHub Actions 多架构制品与 GHCR 容器发布流水线
