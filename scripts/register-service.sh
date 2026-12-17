#!/bin/bash
# ==========================================
# Skryx Linux Systemd 服务注册脚本
# 将各服务注册为systemd服务，实现自启+守护
# ==========================================

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVICE_DIR="/etc/systemd/system"

# 颜色
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}==========================================${NC}"
echo -e "${GREEN}  Skryx Systemd 服务注册${NC}"
echo -e "${GREEN}==========================================${NC}\n"

# 检查root权限
if [ "$EUID" -ne 0 ]; then
    echo "请使用 sudo 运行此脚本"
    exit 1
fi

# ==========================================
# 创建各服务的systemd单元文件
# ==========================================

# 1. Go扫描引擎服务
echo -e "${GREEN}[*] 创建扫描引擎服务...${NC}"
cat > "$SERVICE_DIR/skryx-scanner.service" << EOF
[Unit]
Description=Skryx Scanner Engine (Go)
After=network.target

[Service]
Type=simple
EnvironmentFile=$PROJECT_ROOT/.env.local
WorkingDirectory=$PROJECT_ROOT/scanner-engine
ExecStart=$PROJECT_ROOT/scanner-engine/scanner --bind-host=127.0.0.1 --api-port=8082 --proxy-port=8083
Restart=always
RestartSec=5
StandardOutput=append:$PROJECT_ROOT/logs/scanner.log
StandardError=append:$PROJECT_ROOT/logs/scanner.log

[Install]
WantedBy=multi-user.target
EOF

# 4. 管理后台服务
echo -e "${GREEN}[*] 创建管理后台服务...${NC}"
cat > "$SERVICE_DIR/skryx-dashboard.service" << EOF
[Unit]
Description=Skryx Dashboard (React)
After=network.target skryx-scanner.service

[Service]
Type=simple
WorkingDirectory=$PROJECT_ROOT/dashboard
ExecStart=/usr/bin/npm run preview -- --port 4000 --host
Restart=always
RestartSec=5
StandardOutput=append:$PROJECT_ROOT/logs/dashboard.log
StandardError=append:$PROJECT_ROOT/logs/dashboard.log

[Install]
WantedBy=multi-user.target
EOF

# ==========================================
# 重新加载并启用服务
# ==========================================
echo -e "\n${GREEN}[*] 重新加载 systemd...${NC}"
systemctl daemon-reload

for svc in scanner dashboard; do
    echo -e "${GREEN}[*] 启用 skryx-$svc...${NC}"
    systemctl enable skryx-$svc
done

echo -e "\n${GREEN}==========================================${NC}"
echo -e "${GREEN}  注册完成!${NC}"
echo -e "${GREEN}==========================================${NC}"
echo -e "\n管理命令:"
echo -e "  启动所有: systemctl start skryx-{scanner,dashboard}"
echo -e "  停止所有: systemctl stop skryx-{scanner,dashboard}"
echo -e "  重启:    systemctl restart skryx-scanner"
echo -e "  状态:    systemctl status skryx-scanner"
echo -e "  日志:    journalctl -u skryx-scanner -f\n"
