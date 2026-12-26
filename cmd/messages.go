package cmd

// DownloadMsg 是下载 v5-result 完成后打印的使用说明。
// 原先定义在 utils/file_utils.go，但仅被 cmd 的 runDownload 引用，
// 属前端展示文案，故随前端迁移到 cmd 包。
var DownloadMsg = `
这是基于 v5-result 分支自动生成的定制版 V2Ray。
已注入 cf-scanner 的 result.json 自动加载逻辑。
请把 result.json 放在 v5-result 同目录的 result 文件夹里
json 格式为：
[
  {
    "address": "104.16.244.51"
  },
  {
    "address": "104.19.46.94"
  }
]
config.json 文件配置的出站 tag 只要头部为 “cdn-” 如 "cdn-proxy"
则生成由 result.json 地址池 IP 组成的出站列表，tag 为 "cdn-proxy-序号"
出站路由写: 
"outbounds": [
  {
    "protocol": "vless",
    "tag": "cdn-vless",
    "settings": {
      "vnext": [
        {
          "address" //可不填, 填了也会被覆盖, 生成除 address 不同, 其他配置相同的出站列表
          "port": 443,
          "users": [
            {
              "id": "UUID",
              "encryption": "none"
            }
          ]
        }
      ]
    },
    "streamSettings": {
      "network": "ws",
      "security": "tls",
      "tlsSettings": {
        "serverName": "cf 代理你的网站名",
        "allowInsecure": false
      },
      "wsSettings": {
        "path": "/",
        "headers": {
          "Host": "cf 代理你的网站名"
        }
      }
    }
  }
]
"routing": {
  "domainStrategy": "AsIs",
  "balancers": [
    {
      "tag": "cdn-balancer",
      "selector": [
        "cdn-"
      ],
      "strategy": {
        "type": "random"
      }
    }
  ],
  "rules": [
    {
      "type": "field",
      "balancerTag": "cdn-balancer",
      "inboundTag": "yourfrom"
    }
  ]
}`
