#!/bin/bash
#
# DNS Admin Deployment Script
#
# Usage: ./deploy.sh [dns-1|dns-2|dns-3|dns-4|dns-5|all|lxc|chr]
#
# Prerequisites:
# - SSH access as 'dns' user to target servers (dns-1, dns-2)
# - SSH access as 'root' to Proxmox hosts (dns-3, dns-4 in LXC containers)
# - SSH access as 'admin' to Paradox CHR (dns-5 in container)
# - podman (brew install podman), or docker + skopeo, for CHR deployment
# - Server IPs defined in environment or below
#

set -e

# Server configuration - set these or use environment variables
# VM-based DNS servers (QTRN subnet)
DNS1_IP="${DNS1_IP:-23.148.184.39}"
DNS2_IP="${DNS2_IP:-23.148.184.40}"
SSH_USER="${SSH_USER:-dns}"

# LXC-based DNS servers (Proxmox hosts)
DNS3_PVE_IP="${DNS3_PVE_IP:-209.182.235.45}"
DNS4_PVE_IP="${DNS4_PVE_IP:-172.93.55.21}"
DNS3_LXC_VMID="${DNS3_LXC_VMID:-107}"
DNS4_LXC_VMID="${DNS4_LXC_VMID:-108}"
PVE_USER="${PVE_USER:-root}"

# CHR-based DNS server (Paradox)
DNS5_CHR_IP="${DNS5_CHR_IP:-23.154.8.32}"
CHR_USER="${CHR_USER:-admin}"
CHR_CONTAINER_DIR="${CHR_CONTAINER_DIR:-disk1/containers}"
CHR_CONTAINER_NAME="${CHR_CONTAINER_NAME:-dns-server}"
CHR_VETH="${CHR_VETH:-veth-dns}"
CHR_MOUNTLIST="${CHR_MOUNTLIST:-dns-data}"
# The CHR has 2 GiB shared with RouterOS and its full BGP tables. Without a
# cap the kernel OOM-kills dns-server (it was down Nov 1-11, 2026). The env
# list holds GOMEMLIMIT so the Go GC works to stay under the cap. The cap also
# has to cover the mmapped blocklist.db (~300 MiB): 450MiB was OOM-killed in
# Nov 2026, so it was raised to 700MiB once Routinator moved to ssdnode-1.
CHR_ENVLIST="${CHR_ENVLIST:-dns-envs}"
CHR_MEMORY_MAX="${CHR_MEMORY_MAX:-700MiB}"
# Optional SSH jump host for the CHR (e.g. dns@23.148.184.39), for when this
# machine's route to Paradox arrives from outside the CHR's mgmt-allowed list
CHR_JUMP="${CHR_JUMP:-}"
CHR_SSH_OPTS=()
if [ -n "$CHR_JUMP" ]; then
    CHR_SSH_OPTS=(-o "ProxyJump=$CHR_JUMP")
fi

# Paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
BINARY_NAME="dns-linux-amd64"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log() { echo -e "${GREEN}[INFO]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

# wait_for_ports <ssh-target> <remote ss command>
# Polls for up to 30s until TCP 53, 443 and 853 are all listening. The server
# loads zones and keys before binding, so a single early check gives false alarms.
# Prints the missing ports and returns 1 on timeout.
wait_for_ports() {
    local target=$1 cmd=$2 listening missing p
    for _ in $(seq 1 15); do
        listening=$(ssh "$target" "$cmd" 2>/dev/null) || true
        missing=""
        for p in 53 443 853; do
            echo "$listening" | grep -qE "[:.]$p[[:space:]]" || missing="$missing $p"
        done
        if [ -z "$missing" ]; then
            return 0
        fi
        sleep 2
    done
    echo "$missing"
    return 1
}

build_backend() {
    log "Building backend for Linux AMD64..."
    cd "$REPO_DIR"
    GOOS=linux GOARCH=amd64 go build -o "$BINARY_NAME" .
    log "Backend built successfully: $BINARY_NAME"
}

build_frontend() {
    log "Building frontend..."
    cd "$REPO_DIR/web"
    npm run build
    log "Frontend built successfully"
}

deploy_to_server() {
    local server_ip=$1
    local server_name=$2
    local server="$SSH_USER@$server_ip"
    
    log "Deploying to $server_name ($server_ip)..."
    
    # Stop service
    log "  Stopping dns-server..."
    ssh "$server" "sudo systemctl stop dns-server" || true
    
    # Deploy backend
    log "  Uploading backend binary..."
    scp "$REPO_DIR/$BINARY_NAME" "$server:/home/dns/$BINARY_NAME.new"
    
    log "  Installing backend binary..."
    ssh "$server" "mv /home/dns/$BINARY_NAME.new /home/dns/dns/$BINARY_NAME && chmod +x /home/dns/dns/$BINARY_NAME"
    
    # Set capabilities
    log "  Setting capabilities for privileged ports..."
    ssh "$server" "sudo setcap 'cap_net_bind_service=+ep' /home/dns/dns/$BINARY_NAME"
    
    # Deploy frontend
    log "  Deploying frontend..."
    ssh "$server" "rm -rf /home/dns/dns/web/dist/dns-admin/browser/*"
    ssh "$server" "mkdir -p /home/dns/dns/web/dist/dns-admin/browser"
    scp -r "$REPO_DIR/web/dist/dns-admin/browser/"* "$server:/home/dns/dns/web/dist/dns-admin/browser/"
    
    # Deploy systemd configs (service + health check)
    log "  Deploying systemd configs..."
    scp "$REPO_DIR/configs/systemd/dns-server-vm.service" "$server:/tmp/dns-server.service"
    scp "$REPO_DIR/configs/systemd/dns-health-check.sh" "$server:/tmp/dns-health-check.sh"
    scp "$REPO_DIR/configs/systemd/dns-health-check.service" "$server:/tmp/dns-health-check.service"
    scp "$REPO_DIR/configs/systemd/dns-health-check.timer" "$server:/tmp/dns-health-check.timer"
    ssh "$server" "sudo mv /tmp/dns-server.service /etc/systemd/system/dns-server.service && \
        sudo mv /tmp/dns-health-check.sh /usr/local/bin/dns-health-check.sh && \
        sudo chmod +x /usr/local/bin/dns-health-check.sh && \
        sudo mv /tmp/dns-health-check.service /etc/systemd/system/dns-health-check.service && \
        sudo mv /tmp/dns-health-check.timer /etc/systemd/system/dns-health-check.timer && \
        sudo systemctl daemon-reload && \
        sudo systemctl enable dns-health-check.timer && \
        sudo systemctl start dns-health-check.timer"
    
    # Start service
    log "  Starting dns-server..."
    ssh "$server" "sudo systemctl start dns-server"
    
    # Verify
    log "  Verifying deployment..."
    sleep 2
    if ssh "$server" "sudo systemctl is-active --quiet dns-server"; then
        log "  ✓ Service is running"
    else
        error "  ✗ Service failed to start! Check: ssh $server 'sudo journalctl -u dns-server -n 50'"
    fi
    
    # Check ports
    local missing
    if missing=$(wait_for_ports "$server" "ss -Htln"); then
        log "  ✓ All ports listening (53, 443, 853)"
    else
        warn "  ⚠ Not listening after 30s:$missing. Check: ssh $server 'sudo ss -tlpn'"
    fi
    
    log "  ✓ $server_name deployment complete"
}

# Deploy to LXC container on Proxmox host
deploy_to_lxc() {
    local pve_ip=$1
    local vmid=$2
    local server_name=$3
    local pve_server="$PVE_USER@$pve_ip"
    
    log "Deploying to $server_name (LXC $vmid on $pve_ip)..."
    
    # Check if container is running
    log "  Checking container status..."
    if ! ssh "$pve_server" "pct status $vmid" | grep -q "running"; then
        error "  ✗ Container $vmid is not running! Start it first: pct start $vmid"
    fi
    
    # Stop service inside container
    log "  Stopping dns-server..."
    ssh "$pve_server" "pct exec $vmid -- systemctl stop dns-server" || true
    
    # Copy binary to Proxmox host first, then into container
    log "  Uploading backend binary..."
    scp "$REPO_DIR/$BINARY_NAME" "$pve_server:/tmp/$BINARY_NAME"
    
    log "  Installing backend binary into container..."
    ssh "$pve_server" "pct push $vmid /tmp/$BINARY_NAME /opt/dns-server/dns-server"
    ssh "$pve_server" "pct exec $vmid -- chmod +x /opt/dns-server/dns-server"
    ssh "$pve_server" "rm /tmp/$BINARY_NAME"
    
    # Deploy frontend - create tarball first for easier transfer (exclude macOS metadata)
    # Use per-VMID temp files to allow parallel LXC deploys
    local frontend_tar="/tmp/dns-frontend-${vmid}.tar.gz"
    log "  Packaging frontend..."
    cd "$REPO_DIR"
    COPYFILE_DISABLE=1 tar -czf "$frontend_tar" -C web/dist/dns-admin/browser .
    
    log "  Uploading frontend..."
    scp "$frontend_tar" "$pve_server:/tmp/dns-frontend-${vmid}.tar.gz"
    
    log "  Installing frontend into container..."
    ssh "$pve_server" "pct exec $vmid -- mkdir -p /opt/dns-server/web/dist/dns-admin/browser"
    ssh "$pve_server" "pct exec $vmid -- rm -rf /opt/dns-server/web/dist/dns-admin/browser/*"
    ssh "$pve_server" "pct push $vmid /tmp/dns-frontend-${vmid}.tar.gz /tmp/dns-frontend-${vmid}.tar.gz"
    ssh "$pve_server" "pct exec $vmid -- tar -xzf /tmp/dns-frontend-${vmid}.tar.gz -C /opt/dns-server/web/dist/dns-admin/browser"
    ssh "$pve_server" "pct exec $vmid -- rm /tmp/dns-frontend-${vmid}.tar.gz"
    ssh "$pve_server" "rm /tmp/dns-frontend-${vmid}.tar.gz"
    rm "$frontend_tar"
    
    # Remove any macOS metadata files that might have been created
    ssh "$pve_server" "pct exec $vmid -- find /opt/dns-server/web -name '._*' -delete 2>/dev/null" || true
    
    # Deploy systemd configs (service + health check)
    log "  Deploying systemd configs..."
    scp "$REPO_DIR/configs/systemd/dns-server-lxc.service" "$pve_server:/tmp/dns-server.service"
    scp "$REPO_DIR/configs/systemd/dns-health-check.sh" "$pve_server:/tmp/dns-health-check.sh"
    scp "$REPO_DIR/configs/systemd/dns-health-check.service" "$pve_server:/tmp/dns-health-check.service"
    scp "$REPO_DIR/configs/systemd/dns-health-check.timer" "$pve_server:/tmp/dns-health-check.timer"
    ssh "$pve_server" "pct push $vmid /tmp/dns-server.service /etc/systemd/system/dns-server.service"
    ssh "$pve_server" "pct push $vmid /tmp/dns-health-check.sh /usr/local/bin/dns-health-check.sh"
    ssh "$pve_server" "pct exec $vmid -- chmod +x /usr/local/bin/dns-health-check.sh"
    ssh "$pve_server" "pct push $vmid /tmp/dns-health-check.service /etc/systemd/system/dns-health-check.service"
    ssh "$pve_server" "pct push $vmid /tmp/dns-health-check.timer /etc/systemd/system/dns-health-check.timer"
    ssh "$pve_server" "pct exec $vmid -- systemctl daemon-reload"
    ssh "$pve_server" "pct exec $vmid -- systemctl enable dns-health-check.timer"
    ssh "$pve_server" "pct exec $vmid -- systemctl start dns-health-check.timer"
    ssh "$pve_server" "rm /tmp/dns-server.service /tmp/dns-health-check.sh /tmp/dns-health-check.service /tmp/dns-health-check.timer"
    
    # Start service
    log "  Starting dns-server..."
    ssh "$pve_server" "pct exec $vmid -- systemctl start dns-server"
    
    # Verify
    log "  Verifying deployment..."
    sleep 2
    if ssh "$pve_server" "pct exec $vmid -- systemctl is-active --quiet dns-server"; then
        log "  ✓ Service is running"
    else
        error "  ✗ Service failed to start! Check: ssh $pve_server 'pct exec $vmid -- journalctl -u dns-server -n 50'"
    fi
    
    # Check ports (inside container)
    local missing
    if missing=$(wait_for_ports "$pve_server" "pct exec $vmid -- ss -Htln"); then
        log "  ✓ All ports listening inside container (53, 443, 853)"
    else
        warn "  ⚠ Not listening after 30s:$missing. Check: ssh $pve_server 'pct exec $vmid -- ss -tlpn'"
    fi
    
    log "  ✓ $server_name deployment complete"
}

# Build Docker image for CHR (MikroTik container)
# Sets DOCKER_IMAGE_TAR to the path of the built tar file
build_docker_image() {
    log "Building container image for CHR deployment..."
    cd "$REPO_DIR"
    DOCKER_IMAGE_TAR="/tmp/dns-server-chr.tar"
    rm -f "$DOCKER_IMAGE_TAR"  # neither tool overwrites an existing archive

    # Use Dockerfile.prebuilt since we already have the compiled binary and frontend.
    # MikroTik requires the Docker v1 archive format (layer.tar), not OCI
    # (blobs/sha256/). Podman writes that directly; with Docker, skopeo converts.
    if command -v podman &> /dev/null && ! command -v docker &> /dev/null; then
        if ! podman info &> /dev/null; then
            log "  Starting podman machine..."
            podman machine start || error "Could not start podman machine. Run: podman machine init && podman machine start"
        fi
        log "  Building image with podman..."
        # --format docker keeps the HEALTHCHECK, which OCI images drop
        podman build --format docker --platform linux/amd64 \
            -f Dockerfile.prebuilt --build-arg BINARY="$BINARY_NAME" \
            -t dns-server:chr .
        log "  Saving as Docker v1 archive (required for MikroTik)..."
        podman save --format docker-archive -o "$DOCKER_IMAGE_TAR" localhost/dns-server:chr
    elif command -v docker &> /dev/null; then
        if ! command -v skopeo &> /dev/null; then
            error "skopeo is not installed. Install with: brew install skopeo"
        fi
        log "  Building image with docker..."
        DOCKER_BUILDKIT=0 docker build --platform linux/amd64 \
            -f Dockerfile.prebuilt --build-arg BINARY="$BINARY_NAME" \
            -t dns-server:chr .
        log "  Converting to Docker v1 format (required for MikroTik)..."
        # skopeo ignores docker contexts (e.g. Colima), so pass the active endpoint
        local daemon_host
        daemon_host="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}"
        if [ -n "$daemon_host" ]; then
            skopeo copy --src-daemon-host "$daemon_host" docker-daemon:dns-server:chr "docker-archive:$DOCKER_IMAGE_TAR"
        else
            skopeo copy docker-daemon:dns-server:chr "docker-archive:$DOCKER_IMAGE_TAR"
        fi
    else
        error "Neither podman nor docker is installed. Install with: brew install podman"
    fi

    log "  Image built: $DOCKER_IMAGE_TAR"
}

chr_ssh() { ssh ${CHR_SSH_OPTS[@]+"${CHR_SSH_OPTS[@]}"} "$@"; }
chr_scp() { scp ${CHR_SSH_OPTS[@]+"${CHR_SSH_OPTS[@]}"} "$@"; }

# Deploy to MikroTik CHR container
deploy_to_chr() {
    local chr_ip=$1
    local server_name=$2
    local chr_server="$CHR_USER@$chr_ip"
    local container_tar="${CHR_CONTAINER_DIR}/${CHR_CONTAINER_NAME}.tar"
    local container_root="${CHR_CONTAINER_DIR}/dns"
    
    log "Deploying to $server_name (CHR container on $chr_ip)..."
    
    # Build Docker image (unless skip-build or image already exists from pre-build)
    local tar_path="/tmp/dns-server-chr.tar"
    # The image only packages the binary and frontend already built, so it
    # is built even with --skip-build.
    if [ -f "$tar_path" ]; then
        log "  Using existing Docker image: $tar_path"
    else
        build_docker_image
        tar_path="$DOCKER_IMAGE_TAR"
    fi
    
    # Get current container number - check by name OR by root-dir (in case name differs)
    log "  Checking for existing container..."
    local container_num
    container_num=$(chr_ssh "$chr_server" "/container/print where name=\"$CHR_CONTAINER_NAME\"" 2>/dev/null | grep -oE "^[0-9]+" | head -1 || echo "")
    
    # If not found by name, check by root-dir
    if [ -z "$container_num" ]; then
        container_num=$(chr_ssh "$chr_server" "/container/print where root-dir=\"/$container_root\"" 2>/dev/null | grep -oE "^[0-9]+" | head -1 || echo "")
    fi
    
    # Stop existing container
    if [ -n "$container_num" ]; then
        log "  Stopping existing container $container_num..."
        chr_ssh "$chr_server" "/container/stop $container_num" 2>/dev/null || true
        sleep 3
        
        # Wait for container to stop
        local max_wait=30
        local waited=0
        while [ $waited -lt $max_wait ]; do
            local status
            status=$(chr_ssh "$chr_server" "/container/print proplist=status where .id=$container_num" 2>/dev/null | grep -oE "(stopped|running|extracting)" | head -1 || echo "stopped")
            if [ "$status" = "stopped" ] || [ -z "$status" ]; then
                break
            fi
            log "  Waiting for container to stop... ($status)"
            sleep 2
            waited=$((waited + 2))
        done
        
        log "  Removing old container..."
        chr_ssh "$chr_server" "/container/remove $container_num" 2>/dev/null || true
        sleep 2
    fi
    
    # Remove old container files (but keep data!)
    log "  Cleaning old container files (preserving data)..."
    chr_ssh "$chr_server" "/file/remove \"$container_tar\"" 2>/dev/null || true
    # Note: We do NOT remove $container_root - it may contain the database!
    
    # Upload new image
    log "  Uploading Docker image..."
    chr_scp "$tar_path" "$chr_server:/$container_tar"
    
    # Wait for file to be ready
    sleep 2
    
    # Create new container
    log "  Creating container..."
    chr_ssh "$chr_server" "/container/add file=$container_tar interface=$CHR_VETH root-dir=$container_root name=$CHR_CONTAINER_NAME"
    
    # Wait for container extraction
    log "  Waiting for container extraction..."
    local max_wait=60
    local waited=0
    while [ $waited -lt $max_wait ]; do
        local status
        status=$(chr_ssh "$chr_server" "/container/print proplist=status where name=\"$CHR_CONTAINER_NAME\"" 2>/dev/null | grep -oE "(stopped|running|extracting|error)" | head -1 || echo "")
        if [ "$status" = "stopped" ]; then
            log "  Container extracted (status: stopped)"
            break
        elif [ "$status" = "extracting" ]; then
            log "  Container extracting..."
        elif [ "$status" = "error" ]; then
            error "  Container extraction failed! Check: ssh $chr_server '/container/print detail'"
        fi
        sleep 3
        waited=$((waited + 3))
    done
    
    # Get new container number
    container_num=$(chr_ssh "$chr_server" "/container/print where name=\"$CHR_CONTAINER_NAME\"" 2>/dev/null | grep -oE "^[0-9]+" | head -1)
    if [ -z "$container_num" ]; then
        error "Could not find container after creation. Check: ssh $chr_server '/container/print'"
    fi
    
    # Configure container
    log "  Configuring container $container_num..."
    chr_ssh "$chr_server" "/container/set $container_num mountlists=$CHR_MOUNTLIST envlists=$CHR_ENVLIST memory-max=$CHR_MEMORY_MAX start-on-boot=yes logging=yes"
    
    # Start container
    log "  Starting container..."
    chr_ssh "$chr_server" "/container/start $container_num"
    
    # Wait for the container to come up. RouterOS flags: R=running, H=healthy,
    # C=starting-with-healthcheck, N=starting, S=stopped, E=extracting.
    log "  Verifying deployment..."
    local status_line flags
    for _ in $(seq 1 30); do
        status_line=$(chr_ssh "$chr_server" "/container/print brief where name=\"$CHR_CONTAINER_NAME\"" 2>/dev/null | grep -E "^\s*[0-9]" | head -1 || echo "")
        flags=$(echo "$status_line" | awk '{print $2}')
        case "$flags" in
            *H*|*R*) break ;;
            *C*|*N*) sleep 2 ;;
            *) break ;;
        esac
    done
    case "$flags" in
        *H*) log "  ✓ Container is healthy" ;;
        *R*) log "  ✓ Container is running" ;;
        *C*|*N*) warn "  ⚠ Container still starting after 60s. Status: $status_line" ;;
        *) error "  ✗ Container failed to start. Status: $status_line. Check: ssh $chr_server '/container/print detail'" ;;
    esac
    
    # Check the API (/api/status), from the jump host if one is configured
    log "  Checking API..."
    local api_ok=false
    for _ in $(seq 1 15); do
        local body
        if [ -n "$CHR_JUMP" ]; then
            body=$(ssh "$CHR_JUMP" "curl -s -k --connect-timeout 5 https://$chr_ip/api/status" 2>/dev/null || true)
        else
            body=$(curl -s -k --connect-timeout 5 "https://$chr_ip/api/status" 2>/dev/null || true)
        fi
        if echo "$body" | grep -q '"status":"running"'; then
            api_ok=true
            break
        fi
        sleep 2
    done
    if [ "$api_ok" = true ]; then
        log "  ✓ API responding"
    else
        warn "  ⚠ API not responding after 30s at https://$chr_ip/api/status"
    fi
    
    # Clean up local temp file
    rm -f "$tar_path"
    
    log "  ✓ $server_name deployment complete"
}

# Run multiple deploy functions in parallel with per-server log capture
deploy_parallel() {
    local pids=()
    local names=()
    local logs=()
    local tmpdir
    tmpdir=$(mktemp -d)

    # Launch each argument pair (function + args) as a background job
    while [ $# -gt 0 ]; do
        local func="$1"; shift
        local args=()
        # Collect args until we hit "---" delimiter or run out
        while [ $# -gt 0 ] && [ "$1" != "---" ]; do
            args+=("$1"); shift
        done
        # Skip the "---" delimiter
        [ $# -gt 0 ] && shift

        local name="${args[${#args[@]}-1]}"  # last arg is always server_name
        local logfile="$tmpdir/$name.log"
        names+=("$name")
        logs+=("$logfile")

        # Run in subshell, capturing output; use trap to always write exit code
        (
            set +e
            trap 'echo $? > "'"$logfile"'.rc"' EXIT
            "$func" "${args[@]}" > "$logfile" 2>&1
        ) &
        pids+=($!)
    done

    # Wait for all and collect results
    local failed=0
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}" 2>/dev/null || true
        local rc
        rc=$(cat "${logs[$i]}.rc" 2>/dev/null || echo "1")
        if [ "$rc" -eq 0 ]; then
            echo -e "${GREEN}[INFO]${NC} ✓ ${names[$i]} deployed successfully"
        else
            echo -e "${RED}[ERROR]${NC} ✗ ${names[$i]} deployment failed (exit code $rc)"
            failed=$((failed + 1))
        fi
    done

    # Show full logs
    echo ""
    for i in "${!names[@]}"; do
        local rc
        rc=$(cat "${logs[$i]}.rc" 2>/dev/null || echo "1")
        echo -e "${GREEN}[INFO]${NC} === ${names[$i]} log ==="
        cat "${logs[$i]}"
        echo ""
    done

    # Cleanup
    rm -rf "$tmpdir"

    if [ "$failed" -gt 0 ]; then
        error "$failed server(s) failed deployment"
    fi
}

show_usage() {
    echo "Usage: $0 [dns-1|dns-2|dns-3|dns-4|dns-5|all|vms|lxc|chr] [--skip-build]"
    echo ""
    echo "Targets:"
    echo "  dns-1        Deploy to DNS server 1 only (VM - $DNS1_IP)"
    echo "  dns-2        Deploy to DNS server 2 only (VM - $DNS2_IP)"
    echo "  dns-3        Deploy to DNS server 3 only (LXC $DNS3_LXC_VMID on $DNS3_PVE_IP)"
    echo "  dns-4        Deploy to DNS server 4 only (LXC $DNS4_LXC_VMID on $DNS4_PVE_IP)"
    echo "  dns-5        Deploy to DNS server 5 only (CHR container on $DNS5_CHR_IP)"
    echo "  vms          Deploy to VM-based servers only (dns-1, dns-2)"
    echo "  lxc          Deploy to LXC-based servers only (dns-3, dns-4)"
    echo "  chr          Deploy to CHR container only (dns-5)"
    echo "  all          Deploy to all servers (default)"
    echo ""
    echo "Options:"
    echo "  --skip-build Skip building and deploy existing artifacts"
    echo ""
    echo "Environment variables:"
    echo "  DNS1_IP      IP address of DNS server 1 (default: $DNS1_IP)"
    echo "  DNS2_IP      IP address of DNS server 2 (default: $DNS2_IP)"
    echo "  DNS3_PVE_IP  Proxmox host IP for DNS server 3 (default: $DNS3_PVE_IP)"
    echo "  DNS4_PVE_IP  Proxmox host IP for DNS server 4 (default: $DNS4_PVE_IP)"
    echo "  DNS3_LXC_VMID LXC VMID for DNS server 3 (default: $DNS3_LXC_VMID)"
    echo "  DNS4_LXC_VMID LXC VMID for DNS server 4 (default: $DNS4_LXC_VMID)"
    echo "  DNS5_CHR_IP  Paradox CHR IP for DNS server 5 (default: $DNS5_CHR_IP)"
    echo "  SSH_USER     SSH user for VM deployment (default: $SSH_USER)"
    echo "  PVE_USER     SSH user for Proxmox hosts (default: $PVE_USER)"
    echo "  CHR_USER     SSH user for CHR deployment (default: $CHR_USER)"
    echo "  CHR_JUMP     SSH jump host for CHR deployment, e.g. dns@$DNS1_IP (default: none)"
}

# Parse arguments
TARGET="${1:-all}"
SKIP_BUILD=false

for arg in "$@"; do
    case $arg in
        --skip-build) SKIP_BUILD=true ;;
        --help|-h) show_usage; exit 0 ;;
    esac
done

# Validate target
case $TARGET in
    dns-1|dns-2|dns-3|dns-4|dns-5|all|vms|lxc|chr) ;;
    --skip-build) TARGET="all" ;;
    *) error "Unknown target: $TARGET. Use dns-1, dns-2, dns-3, dns-4, dns-5, vms, lxc, chr, or all" ;;
esac

# Build
if [ "$SKIP_BUILD" = false ]; then
    build_backend
    build_frontend
else
    log "Skipping build (--skip-build specified)"
    if [ ! -f "$REPO_DIR/$BINARY_NAME" ]; then
        error "Backend binary not found: $REPO_DIR/$BINARY_NAME"
    fi
    if [ ! -d "$REPO_DIR/web/dist/dns-admin/browser" ]; then
        error "Frontend build not found: $REPO_DIR/web/dist/dns-admin/browser"
    fi
fi

# Deploy
case $TARGET in
    dns-1)
        deploy_to_server "$DNS1_IP" "dns-1"
        ;;
    dns-2)
        deploy_to_server "$DNS2_IP" "dns-2"
        ;;
    dns-3)
        deploy_to_lxc "$DNS3_PVE_IP" "$DNS3_LXC_VMID" "dns-3"
        ;;
    dns-4)
        deploy_to_lxc "$DNS4_PVE_IP" "$DNS4_LXC_VMID" "dns-4"
        ;;
    dns-5)
        deploy_to_chr "$DNS5_CHR_IP" "dns-5"
        ;;
    vms)
        deploy_parallel \
            deploy_to_server "$DNS1_IP" "dns-1" --- \
            deploy_to_server "$DNS2_IP" "dns-2"
        ;;
    lxc)
        deploy_parallel \
            deploy_to_lxc "$DNS3_PVE_IP" "$DNS3_LXC_VMID" "dns-3" --- \
            deploy_to_lxc "$DNS4_PVE_IP" "$DNS4_LXC_VMID" "dns-4"
        ;;
    chr)
        deploy_to_chr "$DNS5_CHR_IP" "dns-5"
        ;;
    all)
        # Pre-build Docker image for CHR before parallel phase
        if [ "$SKIP_BUILD" = false ]; then
            build_docker_image
        fi
        deploy_parallel \
            deploy_to_server "$DNS1_IP" "dns-1" --- \
            deploy_to_server "$DNS2_IP" "dns-2" --- \
            deploy_to_lxc "$DNS3_PVE_IP" "$DNS3_LXC_VMID" "dns-3" --- \
            deploy_to_lxc "$DNS4_PVE_IP" "$DNS4_LXC_VMID" "dns-4" --- \
            deploy_to_chr "$DNS5_CHR_IP" "dns-5"
        ;;
esac

log "=========================================="
log "Deployment complete!"
log "=========================================="
