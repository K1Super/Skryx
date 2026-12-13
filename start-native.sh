#!/bin/bash
# ==========================================
# Skryx 本地原生部署管理脚本
# Linux/Mac 版本 - 本地原生部署
# ==========================================

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_VERSION="$(tr -d '\r\n' < "$PROJECT_ROOT/VERSION" 2>/dev/null || echo dev)"
LOG_DIR="$PROJECT_ROOT/logs"
PID_DIR="$PROJECT_ROOT/.pids"

mkdir -p "$LOG_DIR" "$PID_DIR"

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

INFO="${BLUE}[INFO]${NC}"
OK="${GREEN}[OK]${NC}"
WARN="${YELLOW}[WARN]${NC}"
ERR="${RED}[ERROR]${NC}"

# 读取统一环境配置（与 start.bat、scanner-engine 共用）
if [ -f "$PROJECT_ROOT/.env.local" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$PROJECT_ROOT/.env.local"
    set +a
fi

# 端口配置（.env.local 优先）
SCANNER_API_PORT=${SCANNER_API_PORT:-8082}
SCANNER_PROXY_PORT=${SCANNER_PROXY_PORT:-8083}
DASHBOARD_PORT=${DASHBOARD_PORT:-4000}
BIND_HOST=${BIND_HOST:-127.0.0.1}

check_port() {
    local name=$1
    local port=$2
    if lsof -i :$port > /dev/null 2>&1; then
        echo -e "  ${OK} $name - 端口 $port - ${GREEN}运行中${NC}"
    else
        echo -e "  ${ERR} $name - 端口 $port - ${RED}未运行${NC}"
    fi
}

check_env() {
    echo -e "\n${BLUE}==========================================${NC}"
    echo -e "${BLUE}  环境依赖检查${NC}"
    echo -e "${BLUE}==========================================${NC}\n"
    
    # Go
    if command -v go &> /dev/null; then
        echo -e "  ${OK} Go: $(go version)"
    else
        echo -e "  ${ERR} Go 未安装"
    fi
    
    # Node.js
    if command -v node &> /dev/null; then
        echo -e "  ${OK} Node.js: $(node --version)"
    else
        echo -e "  ${ERR} Node.js 未安装"
    fi
    
    # PostgreSQL
    if command -v psql &> /dev/null; then
        echo -e "  ${OK} PostgreSQL 已安装"
    else
        echo -e "  ${WARN} PostgreSQL 未在PATH中"
    fi
    
    echo ""
}

init_db() {
    echo -e "\n${INFO} 初始化数据库...\n"
    
    # PostgreSQL
    echo -e "  ${INFO} 初始化 PostgreSQL..."
    if [ -z "$PG_PASSWORD" ]; then
        echo -e "  ${ERR} PG_PASSWORD 未设置，请在 .env.local 中配置"
        return 1
    fi
    PGPASSWORD="$PG_PASSWORD" psql -U "${PG_USER:-postgres}" -h "${PG_HOST:-localhost}" -c "CREATE DATABASE ${PG_DB:-skryx};" 2>/dev/null || true
    echo -e "  ${OK} PostgreSQL 初始化完成"
    echo -e "  ${INFO} 扫描引擎会在启动时自动创建 scanner schema 与数据表"
    
    echo -e "\n${OK} 数据库初始化完成\n"
}

start_all() {
    echo -e "\n${BLUE}==========================================${NC}"
    echo -e "${BLUE}  启动所有服务（本地原生模式） v$APP_VERSION${NC}"
    echo -e "${BLUE}==========================================${NC}\n"
    
    # PostgreSQL
    echo -e "  ${INFO} [1/3] 检查 PostgreSQL..."
    if ! pg_isready -h localhost -p 5432 2>/dev/null; then
        if command -v pg_ctl &> /dev/null; then
            pg_ctl start 2>/dev/null || sudo systemctl start postgresql 2>/dev/null || true
        else
            sudo systemctl start postgresql 2>/dev/null || true
        fi
        sleep 2
    fi
    echo -e "  ${OK} PostgreSQL"
    
    # 扫描引擎
    echo -e "  ${INFO} [2/3] 启动 Go 扫描引擎..."
    cd "$PROJECT_ROOT/scanner-engine"
    if [ -f "./scanner" ] || [ -f "./scanner.exe" ]; then
        nohup ./scanner --bind-host=$BIND_HOST --api-port=$SCANNER_API_PORT --proxy-port=$SCANNER_PROXY_PORT \
            > "$LOG_DIR/scanner.log" 2>&1 &
    else
        nohup go run main.go --bind-host=$BIND_HOST --api-port=$SCANNER_API_PORT --proxy-port=$SCANNER_PROXY_PORT \
            > "$LOG_DIR/scanner.log" 2>&1 &
    fi
    echo $! > "$PID_DIR/scanner.pid"
    cd "$PROJECT_ROOT"
    echo -e "  ${OK} 扫描引擎 (API $SCANNER_API_PORT, 代理 $SCANNER_PROXY_PORT)"
    
    # 管理后台
    echo -e "  ${INFO} [3/3] 启动 React 管理后台..."
    if [ -d "$PROJECT_ROOT/dashboard/node_modules" ]; then
        cd "$PROJECT_ROOT/dashboard"
        nohup npm run dev -- --port $DASHBOARD_PORT > "$LOG_DIR/dashboard.log" 2>&1 &
        echo $! > "$PID_DIR/dashboard.pid"
        cd "$PROJECT_ROOT"
        echo -e "  ${OK} 管理后台 (端口 $DASHBOARD_PORT)"
    else
        echo -e "  ${WARN} 管理后台依赖未安装"
    fi
    
    echo -e "\n${GREEN}==========================================${NC}"
    echo -e "${GREEN}  服务启动完成!${NC}"
    echo -e "${GREEN}==========================================${NC}"
    echo -e "  扫描引擎API:   http://localhost:$SCANNER_API_PORT/api"
    echo -e "  扫描代理:      http://localhost:$SCANNER_PROXY_PORT"
    echo -e "  管理后台:      http://localhost:$DASHBOARD_PORT"
    echo -e "  日志目录:      $LOG_DIR\n"
}

stop_all() {
    echo -e "\n${INFO} 停止所有服务...\n"
    
    for pidfile in "$PID_DIR"/*.pid; do
        if [ -f "$pidfile" ]; then
            local name=$(basename "$pidfile" .pid)
            local pid=$(cat "$pidfile")
            if kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null || true
                echo -e "  ${OK} $name (PID: $pid) 已停止"
            else
                echo -e "  ${WARN} $name (PID: $pid) 进程不存在"
            fi
            rm -f "$pidfile"
        fi
    done
    
    echo -e "\n${OK} 所有服务已停止\n"
}

show_status() {
    echo -e "\n${BLUE}==========================================${NC}"
    echo -e "${BLUE}  服务运行状态${NC}"
    echo -e "${BLUE}==========================================${NC}\n"
    
    check_port "PostgreSQL" 5432
    check_port "扫描引擎API" $SCANNER_API_PORT
    check_port "扫描代理" $SCANNER_PROXY_PORT
    check_port "管理后台" $DASHBOARD_PORT
    
    echo ""
}

view_logs() {
    echo -e "\n选择日志:"
    echo "  1) 扫描引擎"
    echo "  2) 管理后台"
    read -p "选择: " choice
    
    case $choice in
        1) tail -f "$LOG_DIR/scanner.log" ;;
        2) tail -f "$LOG_DIR/dashboard.log" ;;
        *) echo "无效选择" ;;
    esac
}

build_all() {
    echo -e "\n${INFO} 构建所有项目...\n"
    
    echo -e "  ${INFO} [1/2] 构建 Go 扫描引擎..."
    cd "$PROJECT_ROOT/scanner-engine"
    go build -ldflags "-X skryx/scanner/internal/version.Value=$APP_VERSION" -o scanner . && echo -e "  ${OK} 扫描引擎构建完成" || echo -e "  ${ERR} 扫描引擎构建失败"
    
    echo -e "\n  ${INFO} [2/2] 构建 React 管理后台..."
    cd "$PROJECT_ROOT/dashboard"
    npm install && npm run build && echo -e "  ${OK} 管理后台构建完成" || echo -e "  ${ERR} 管理后台构建失败"
    
    cd "$PROJECT_ROOT"
    echo -e "\n${OK} 全部构建完成\n"
}

clean_env() {
    echo -e "\n${INFO} 清理环境..."
    rm -f "$PROJECT_ROOT/scanner-engine/scanner"
    rm -f "$PROJECT_ROOT/scanner-engine/scanner.exe"
    rm -rf "$PROJECT_ROOT/dashboard/dist"
    rm -f "$LOG_DIR"/*.log
    rm -f "$PID_DIR"/*.pid
    echo -e "${OK} 清理完成\n"
}

# 主菜单
case "$1" in
    check) check_env ;;
    init) init_db ;;
    start) start_all ;;
    stop) stop_all ;;
    restart) stop_all; sleep 2; start_all ;;
    status) show_status ;;
    logs) view_logs ;;
    build) build_all ;;
    clean) clean_env ;;
    *)
        echo "Skryx 本地部署管理工具"
        echo ""
        echo "用法: $0 {check|init|start|stop|restart|status|logs|build|clean}"
        echo ""
        echo "命令说明:"
        echo "  check    环境依赖检查"
        echo "  init     初始化数据库"
        echo "  start    启动所有服务"
        echo "  stop     停止所有服务"
        echo "  restart  重启所有服务"
        echo "  status   查看服务状态"
        echo "  logs     查看实时日志"
        echo "  build    构建所有项目"
        echo "  clean    清理环境"
        ;;
esac
