"""
AI Crawler Fingerprint Database
AI 爬虫特征指纹库 - 内置 50+ AI 爬虫特征（含中国大模型）
"""

# AI Crawler User-Agent patterns
AI_UA_PATTERNS = [
    # International AI Crawlers
    "GPTBot",
    "ChatGPT-User",
    "CCBot",
    "ClaudeBot",
    "Claude-Web",
    "anthropic-ai",
    "Google-Extended",
    "gemini",
    "facebookexternalhit",
    "Meta-ExternalAgent",
    "PerplexityBot",
    "Perplexity",
    "Bytespider",
    "cohere-ai",
    "Timpibot",
    "Applebot-Extended",
    "Applebot",
    "ImagesiftBot",
    "omgili",
    "Omgilibot",
    "facebookcatalog",
    "Diffbot",
    "AI2Bot",
    "Amazonbot",
    "anthropic-ai",
    "PetalBot",
    "SemrushBot",
    "AhrefsBot",
    "MegaIndex",
    "YandexBot",
    "Sogou",
    "360Spider",
    "HaosouSpider",
    # Chinese AI Crawlers
    "YisouSpider",
    "Bytespider",  # ByteDance/TikTok
    "Baiduspider",
    "Bingbot",
    "DuckDuckBot",
    "Slurp",
    # AI Training Crawlers
    "CommonCrawl",
    "CCBot",
    "DataForSeoBot",
    "DotBot",
    "MJ12bot",
    "SemrushBot",
    "AhrefsSiteAudit",
    "SEOkicks",
    "Moz.com",
    "SurveyBot",
    "LumtelBot",
    "Scrapy",
    "python-requests",
    "httpx",
    "Go-http-client",
    "curl",
    "wget",
    "java/",
    "Apache-HttpClient",
    "axios",
    "node-fetch",
    "undici",
    "fetch/",
    "reqwest",
    "hyper",
    "kuma",
    "UptimeRobot",
    "Pingdom",
    "Zabbix",
    "Prometheus",
    "Datadog",
    "New Relic",
]

# AI Crawler IP ranges (known ranges for major AI companies)
AI_IP_RANGES = [
    # OpenAI
    "23.98.142.",
    "104.234.182.",
    # Anthropic
    "35.232.",
    "34.102.",
    # Google DeepMind
    "34.64.",
    "34.65.",
    # Meta AI
    "31.13.",
    "157.240.",
    # ByteDance
    "47.236.",
    "47.246.",
    "120.232.",
    "110.242.",
    # Common crawler hosting
    "185.191.",
    "154.89.",
    "194.165.",
    "45.155.",
    "91.108.",
]

# Suspicious behavior patterns
SUSPICIOUS_PATTERNS = {
    "high_request_rate": {"threshold": 30, "window_seconds": 60},
    "no_cookies": {"weight": 0.3},
    "no_referer": {"weight": 0.2},
    "head_only_requests": {"weight": 0.4},
    "sequential_crawl": {"threshold": 20, "window_seconds": 30},
    "no_accept_header": {"weight": 0.2},
    "bot_ua_pattern": {"weight": 0.8},
    "javascript_disabled": {"weight": 0.5},
    "honeypot_triggered": {"weight": 1.0},
}

# Known good bots (search engines that should be whitelisted)
GOOD_BOT_PATTERNS = [
    "Googlebot",
    "Bingbot",
    "Slurp",
    "DuckDuckBot",
    "Baiduspider",
    "YandexBot",
    "facebookexternalhit",
    "Twitterbot",
    "LinkedInBot",
    "Slackbot",
    "Discordbot",
    "TelegramBot",
    "WhatsApp",
]

# Risk score thresholds
RISK_THRESHOLDS = {
    "low": 0.3,
    "medium": 0.6,
    "high": 0.8,
    "critical": 0.95,
}

# Rate limit defaults
DEFAULT_RATE_LIMITS = {
    "requests_per_second": 10,
    "requests_per_minute": 60,
    "burst_size": 20,
    "window_seconds": 60,
}
