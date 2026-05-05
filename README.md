# 🛡️ AegisGuard

> Lightweight AI Crawler Intelligent Protection Engine | 轻量级 AI 爬虫智能防护引擎

[**English**](#english) | [**简体中文**](#简体中文) | [**繁體中文**](#繁體中文)

---

<a href="https://github.com/gitstq/AegisGuard"><img src="https://img.shields.io/badge/Python-3.8%2B-blue.svg" alt="Python"></a>
<a href="https://github.com/gitstq/AegisGuard"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License"></a>
<a href="https://github.com/gitstq/AegisGuard"><img src="https://img.shields.io/badge/Zero_Dependencies-✅-brightgreen.svg" alt="Zero Dependencies"></a>
<a href="https://github.com/gitstq/AegisGuard"><img src="https://img.shields.io/badge/Tests-31%20Passed-success.svg" alt="Tests"></a>

---

## 简体中文

### 🎉 项目介绍

**AegisGuard** 是一款轻量级 AI 爬虫智能防护引擎，专为保护网站免受 AI 爬虫（如 GPTBot、ClaudeBot、Bytespider 等）大规模抓取而设计。灵感来源于 AI 爬虫泛滥对独立网站和内容创作者造成的流量吞噬问题。

**解决的核心痛点：**
- 🤖 AI 爬虫（OpenAI、Anthropic、Google、ByteDance 等）大规模抓取网站内容
- 📊 网站带宽和服务器资源被 AI 爬虫无端消耗
- 🔒 网站原创内容被 AI 模型无偿训练使用
- 💰 Cloudflare 等 SaaS 方案成本高昂，不适合中小网站

**自研差异化亮点：**
- ✅ **零外部依赖** — 纯 Python 标准库实现，无需安装任何第三方包
- 🇨🇳 **内置中国 AI 爬虫特征库** — 覆盖文心一言、通义千问、智谱、字节跳动等
- 📊 **实时 Web 统计仪表盘** — 内置可视化监控面板，实时查看拦截数据
- ⚙️ **YAML 驱动规则引擎** — 灵活自定义防护策略，无需修改代码
- 🧠 **智能风险评分** — 多维度请求分析，精准识别 AI 爬虫

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔄 **HTTP 反向代理** | 作为反向代理运行，透明拦截所有入站请求 |
| 🧩 **JavaScript 挑战** | 动态生成 JS 验证，非浏览器客户端自动拦截 |
| 🕸️ **蜜罐链接检测** | 隐藏链接诱捕爬虫，触发即封禁 |
| 🎯 **AI 爬虫指纹库** | 内置 50+ AI 爬虫 UA/行为特征（含中国大模型） |
| ⏱️ **速率限制引擎** | 多级滑动窗口限流（秒级/分钟级/突发） |
| 📈 **IP 信誉评分** | 自动衰减评分系统，智能黑名单管理 |
| 📋 **YAML 规则配置** | 灵活自定义防护策略、白名单、黑名单 |
| 📊 **Web 统计仪表盘** | 实时可视化监控面板，5秒自动刷新 |
| 🔍 **多维度风险分析** | UA、IP、请求头、行为模式、Cookie 综合分析 |
| ✅ **搜索引擎友好** | 内置 Googlebot、Bingbot 等搜索引擎白名单 |

### 🚀 快速开始

**环境要求：**
- Python 3.8 或更高版本
- 无需任何第三方依赖

**安装：**

```bash
# 克隆仓库
git clone https://github.com/gitstq/AegisGuard.git
cd AegisGuard
```

**快速启动（测试模式）：**

```bash
# 启动内置测试服务器（含模拟上游服务）
python3 -m src.cli test
```

**生产部署：**

```bash
# 1. 生成配置文件
python3 -m src.cli config init -o aegisguard.json

# 2. 编辑配置（设置上游服务器地址等）
# 编辑 aegisguard.json 或 configs/aegisguard.yaml

# 3. 启动防护代理
python3 -m src.cli start -c configs/aegisguard.yaml
```

**Docker 部署：**

```bash
docker run -d \
  -p 8080:8080 \
  -p 8081:8081 \
  -v $(pwd)/configs:/app/configs \
  gitstq/aegisguard:latest \
  python3 -m src.cli start -c /app/configs/aegisguard.yaml
```

**Nginx 反向代理配置：**

```nginx
server {
    listen 80;
    server_name yourdomain.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

### 📖 详细使用指南

#### 命令行工具

```bash
# 查看版本
python3 -m src.cli version

# 启动服务器
python3 -m src.cli start [-c config_file]

# 测试模式
python3 -m src.cli test

# 配置管理
python3 -m src.cli config init [-o output_file]
python3 -m src.cli config show [-c config_file]
python3 -m src.cli config validate [-c config_file]

# 查看统计
python3 -m src.cli stats
```

#### 环境变量配置

所有配置项均可通过环境变量覆盖，使用 `AEGIS_` 前缀和 `__` 分隔符：

```bash
# 设置代理端口
export AEGIS_SERVER__PORT=9090

# 设置上游服务器
export AEGIS_SERVER__UPSTREAM=http://myapp:3000

# 启用/关闭功能
export AEGIS_PROTECTION__JS_CHALLENGE=true
export AEGIS_PROTECTION__HONEYPOT=true
```

#### 防护策略配置

```yaml
# 风险评分阈值与对应动作
risk_scoring:
  low_threshold: 0.3        # 低风险阈值
  medium_threshold: 0.6     # 中风险阈值
  high_threshold: 0.8       # 高风险阈值
  critical_threshold: 0.95  # 严重风险阈值
  action:
    safe: allow              # 安全：放行
    low: log                 # 低风险：仅记录
    medium: challenge        # 中风险：JS挑战
    high: block              # 高风险：拦截
    critical: block_and_ban  # 严重：拦截并封禁
```

#### 仪表盘访问

启动后访问 `http://localhost:8081` 查看实时统计仪表盘：

- 📊 **总览面板** — 总请求数、允许/拦截/挑战/封禁统计
- 📋 **实时活动** — 最近 20 条请求的详细信息
- ⚠️ **可疑 IP** — 风险评分最高的 IP 列表
- 🚫 **拦截路径** — 被拦截最多的 URL 路径

### 💡 设计思路与迭代规划

**设计理念：**
- **零依赖哲学** — 纯 Python 标准库实现，降低部署门槛
- **透明代理** — 对上游应用完全透明，无需修改现有代码
- **渐进式防护** — 从日志记录到 JS 挑战到直接拦截，灵活分级
- **搜索引擎友好** — 确保正常 SEO 不受影响

**后续迭代计划：**
- [ ] WebSocket 请求防护支持
- [ ] 机器学习行为分析模型
- [ ] 分布式部署支持（Redis 共享状态）
- [ ] 更多 AI 爬虫特征自动更新
- [ ] WAF 规则导入/导出
- [ ] Prometheus 指标导出
- [ ] 多语言管理 API

### 📦 打包与部署指南

```bash
# 使用 setup.py 安装
pip install .

# 或直接运行
python3 -m src.cli start -c configs/aegisguard.yaml

# 系统服务（systemd）
sudo cp aegisguard.service /etc/systemd/system/
sudo systemctl enable aegisguard
sudo systemctl start aegisguard
```

**兼容环境：**
- ✅ Linux (Ubuntu 20.04+, CentOS 7+, Debian 10+)
- ✅ macOS 12+
- ✅ Windows 10/11 (WSL2 推荐)
- ✅ Docker / Kubernetes
- ✅ 所有主流 Python 3.8+ 环境

### 🤝 贡献指南

欢迎贡献！请遵循以下规范：

1. Fork 本仓库
2. 创建功能分支 (`git checkout -b feat/amazing-feature`)
3. 提交更改 (`git commit -m 'feat: add amazing feature'`)
4. 推送分支 (`git push origin feat/amazing-feature`)
5. 提交 Pull Request

**提交规范：** 遵循 Angular Commit Convention
- `feat:` 新功能
- `fix:` 修复问题
- `docs:` 文档更新
- `refactor:` 代码重构
- `test:` 测试相关
- `chore:` 构建/工具相关

### 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源。

---

## 繁體中文

### 🎉 專案介紹

**AegisGuard** 是一款輕量級 AI 爬蟲智慧防護引擎，專為保護網站免受 AI 爬蟲（如 GPTBot、ClaudeBot、Bytespider 等）大規模抓取而設計。靈感來源於 AI 爬蟲氾濫對獨立網站和內容創作者造成的流量吞噬問題。

**解決的核心痛點：**
- 🤖 AI 爬蟲（OpenAI、Anthropic、Google、ByteDance 等）大規模抓取網站內容
- 📊 網站頻寬和伺服器資源被 AI 爬蟲無端消耗
- 🔒 網站原創內容被 AI 模型無償訓練使用
- 💰 Cloudflare 等 SaaS 方案成本高昂，不適合中小網站

**自研差異化亮點：**
- ✅ **零外部依賴** — 純 Python 標準庫實現，無需安裝任何第三方套件
- 🇨🇳 **內建中國 AI 爬蟲特徵庫** — 覆蓋文心一言、通義千問、智譜、字節跳動等
- 📊 **即時 Web 統計儀表板** — 內建視覺化監控面板，即時查看攔截數據
- ⚙️ **YAML 驅動規則引擎** — 靈活自訂防護策略，無需修改程式碼
- 🧠 **智慧風險評分** — 多維度請求分析，精準識別 AI 爬蟲

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔄 **HTTP 反向代理** | 作為反向代理運行，透明攔截所有入站請求 |
| 🧩 **JavaScript 挑戰** | 動態生成 JS 驗證，非瀏覽器客戶端自動攔截 |
| 🕸️ **蜜罐連結偵測** | 隱藏連結誘捕爬蟲，觸發即封禁 |
| 🎯 **AI 爬蟲指紋庫** | 內建 50+ AI 爬蟲 UA/行為特徵（含中國大模型） |
| ⏱️ **速率限制引擎** | 多級滑動窗口限流（秒級/分鐘級/突發） |
| 📈 **IP 信譽評分** | 自動衰減評分系統，智慧黑名單管理 |
| 📋 **YAML 規則配置** | 靈活自訂防護策略、白名單、黑名單 |
| 📊 **Web 統計儀表板** | 即時視覺化監控面板，5秒自動刷新 |
| 🔍 **多維度風險分析** | UA、IP、請求頭、行為模式、Cookie 綜合分析 |
| ✅ **搜尋引擎友善** | 內建 Googlebot、Bingbot 等搜尋引擎白名單 |

### 🚀 快速開始

**環境需求：**
- Python 3.8 或更高版本
- 無需任何第三方依賴

**安裝：**

```bash
# 克隆倉庫
git clone https://github.com/gitstq/AegisGuard.git
cd AegisGuard
```

**快速啟動（測試模式）：**

```bash
# 啟動內建測試伺服器（含模擬上游服務）
python3 -m src.cli test
```

**生產部署：**

```bash
# 1. 生成設定檔
python3 -m src.cli config init -o aegisguard.json

# 2. 編輯設定（設定上游伺服器位址等）
# 編輯 aegisguard.json 或 configs/aegisguard.yaml

# 3. 啟動防護代理
python3 -m src.cli start -c configs/aegisguard.yaml
```

### 📖 詳細使用指南

#### 命令列工具

```bash
# 查看版本
python3 -m src.cli version

# 啟動伺服器
python3 -m src.cli start [-c config_file]

# 測試模式
python3 -m src.cli test

# 設定管理
python3 -m src.cli config init [-o output_file]
python3 -m src.cli config show [-c config_file]
python3 -m src.cli config validate [-c config_file]
```

#### 環境變數配置

所有設定項均可透過環境變數覆蓋，使用 `AEGIS_` 前綴和 `__` 分隔符：

```bash
export AEGIS_SERVER__PORT=9090
export AEGIS_SERVER__UPSTREAM=http://myapp:3000
export AEGIS_PROTECTION__JS_CHALLENGE=true
```

### 💡 設計思路與迭代規劃

**設計理念：**
- **零依賴哲學** — 純 Python 標準庫實現，降低部署門檻
- **透明代理** — 對上游應用完全透明，無需修改現有程式碼
- **漸進式防護** — 從日誌記錄到 JS 挑戰到直接攔截，靈活分級
- **搜尋引擎友善** — 確保正常 SEO 不受影響

**後續迭代計畫：**
- [ ] WebSocket 請求防護支援
- [ ] 機器學習行為分析模型
- [ ] 分散式部署支援（Redis 共享狀態）
- [ ] 更多 AI 爬蟲特徵自動更新
- [ ] Prometheus 指標匯出

### 🤝 貢獻指南

歡迎貢獻！請遵循 Angular Commit Convention 提交規範。

### 📄 開源協議

本專案基於 [MIT License](LICENSE) 開源。

---

## English

### 🎉 Introduction

**AegisGuard** is a lightweight AI crawler intelligent protection engine designed to shield websites from mass scraping by AI crawlers (GPTBot, ClaudeBot, Bytespider, etc.). Inspired by the growing problem of AI crawlers consuming bandwidth and scraping original content without consent.

**Core Problems Solved:**
- 🤖 Mass content scraping by AI crawlers (OpenAI, Anthropic, Google, ByteDance, etc.)
- 📊 Server bandwidth and resources consumed by AI crawlers
- 🔒 Original content used for AI model training without compensation
- 💰 Expensive SaaS solutions (Cloudflare, etc.) unsuitable for small/medium websites

**Key Differentiators:**
- ✅ **Zero External Dependencies** — Pure Python standard library, no third-party packages
- 🇨🇳 **Built-in Chinese AI Crawler Database** — Covers Baidu, Tongyi, Zhipu, ByteDance, etc.
- 📊 **Real-time Web Dashboard** — Built-in visual monitoring panel with live statistics
- ⚙️ **YAML-driven Rule Engine** — Flexible protection policies without code changes
- 🧠 **Intelligent Risk Scoring** — Multi-dimensional request analysis for precise detection

### ✨ Core Features

| Feature | Description |
|---------|-------------|
| 🔄 **HTTP Reverse Proxy** | Transparent interception of all inbound requests |
| 🧩 **JavaScript Challenge** | Dynamic JS verification, auto-block non-browser clients |
| 🕸️ **Honeypot Detection** | Hidden links trap crawlers, trigger instant bans |
| 🎯 **AI Crawler Fingerprint DB** | 50+ AI crawler UA/behavior patterns (incl. Chinese models) |
| ⏱️ **Rate Limiting Engine** | Multi-level sliding window throttling (sec/min/burst) |
| 📈 **IP Reputation Scoring** | Auto-decay scoring with intelligent blacklist management |
| 📋 **YAML Rule Configuration** | Custom protection policies, whitelists, blacklists |
| 📊 **Web Statistics Dashboard** | Real-time visual monitoring with 5s auto-refresh |
| 🔍 **Multi-dimensional Analysis** | UA, IP, headers, behavior, cookies combined analysis |
| ✅ **Search Engine Friendly** | Built-in Googlebot, Bingbot whitelist |

### 🚀 Quick Start

**Requirements:**
- Python 3.8+
- No external dependencies

**Installation:**

```bash
git clone https://github.com/gitstq/AegisGuard.git
cd AegisGuard
```

**Test Mode:**

```bash
# Start with built-in test upstream server
python3 -m src.cli test
```

**Production Deployment:**

```bash
# 1. Generate config
python3 -m src.cli config init -o aegisguard.json

# 2. Edit config (set upstream server, etc.)
# Edit aegisguard.json or configs/aegisguard.yaml

# 3. Start protection proxy
python3 -m src.cli start -c configs/aegisguard.yaml
```

**Docker Deployment:**

```bash
docker run -d \
  -p 8080:8080 \
  -p 8081:8081 \
  -v $(pwd)/configs:/app/configs \
  gitstq/aegisguard:latest \
  python3 -m src.cli start -c /app/configs/aegisguard.yaml
```

### 📖 Detailed Usage Guide

#### CLI Commands

```bash
# Version info
python3 -m src.cli version

# Start server
python3 -m src.cli start [-c config_file]

# Test mode
python3 -m src.cli test

# Config management
python3 -m src.cli config init [-o output_file]
python3 -m src.cli config show [-c config_file]
python3 -m src.cli config validate [-c config_file]

# View stats
python3 -m src.cli stats
```

#### Environment Variables

All config options can be overridden via environment variables using `AEGIS_` prefix and `__` separator:

```bash
export AEGIS_SERVER__PORT=9090
export AEGIS_SERVER__UPSTREAM=http://myapp:3000
export AEGIS_PROTECTION__JS_CHALLENGE=true
```

#### Protection Policy Configuration

```yaml
risk_scoring:
  low_threshold: 0.3
  medium_threshold: 0.6
  high_threshold: 0.8
  critical_threshold: 0.95
  action:
    safe: allow
    low: log
    medium: challenge
    high: block
    critical: block_and_ban
```

#### Dashboard Access

Visit `http://localhost:8081` after starting to view the real-time statistics dashboard:

- 📊 **Overview Panel** — Total requests, allowed/blocked/challenged/banned stats
- 📋 **Live Activity** — Latest 20 requests with detailed info
- ⚠️ **Suspicious IPs** — Highest risk-scored IP addresses
- 🚫 **Blocked Paths** — Most frequently blocked URL paths

### 💡 Design Philosophy & Roadmap

**Design Principles:**
- **Zero Dependency** — Pure Python standard library for minimal deployment friction
- **Transparent Proxy** — Completely transparent to upstream applications
- **Graduated Protection** — From logging → JS challenge → blocking, flexible escalation
- **SEO Friendly** — Normal search engine crawling unaffected

**Roadmap:**
- [ ] WebSocket request protection
- [ ] ML-based behavior analysis
- [ ] Distributed deployment (Redis shared state)
- [ ] Auto-updating crawler fingerprint database
- [ ] WAF rule import/export
- [ ] Prometheus metrics export
- [ ] Multi-language management API

### 📦 Deployment Guide

```bash
# Install via setup.py
pip install .

# Or run directly
python3 -m src.cli start -c configs/aegisguard.yaml

# System service (systemd)
sudo cp aegisguard.service /etc/systemd/system/
sudo systemctl enable aegisguard
sudo systemctl start aegisguard
```

**Compatible Environments:**
- ✅ Linux (Ubuntu 20.04+, CentOS 7+, Debian 10+)
- ✅ macOS 12+
- ✅ Windows 10/11 (WSL2 recommended)
- ✅ Docker / Kubernetes
- ✅ All Python 3.8+ environments

### 🤝 Contributing

Contributions are welcome! Please follow these guidelines:

1. Fork this repository
2. Create a feature branch (`git checkout -b feat/amazing-feature`)
3. Commit changes (`git commit -m 'feat: add amazing feature'`)
4. Push the branch (`git push origin feat/amazing-feature`)
5. Submit a Pull Request

**Commit Convention:** Follow Angular Commit Convention
- `feat:` New feature
- `fix:` Bug fix
- `docs:` Documentation
- `refactor:` Code refactoring
- `test:` Testing
- `chore:` Build/tooling

### 📄 License

This project is licensed under the [MIT License](LICENSE).

---

**Made with 🛡️ by [gitstq](https://github.com/gitstq)**
