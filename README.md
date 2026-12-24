# LiveGuard 2.0.3 · 候选版

OpenWrt、ImmortalWrt 和 Kwrt 的 IPv4 直播网络守护工具，适配 PassWall 的 Xray 和 sing-box。仅在非直播设备上试用。首次安装默认观察，程序不在后台下载更新。

4KRouter 裁剪版无系统 timeout 时自动使用进程计时器。安装时必须通过正常退出和超时终止自检，无须安装额外软件。此兼容适用于守护和安装器，首次下载优先使用 curl。

## 安装和维护

在 GitHub Releases 选择对应版本。核对标签、源码提交和 SHA256SUMS。ONLINE.txt 为固定引导器 SHA256 的一行命令，CURL.txt 使用官方 HTTPS 初始信任。请从可信渠道独立核实固定摘要，同源清单不构成签名。需要 root、procd、sha256sum、可用 CA 证书和支持 IPv4 HTTPS 的下载器。curl 优先，GNU wget 需支持 --no-config 和 --https-only。uclient-fetch 仅用于已固定摘要的下载，需 timeout 和 -4。无法保证证书校验时请用离线工件。

- 在 SSH 终端粘贴 ONLINE.txt 全文。能够识别的旧版自动进入升级事务。未知脚本停止，已核对的早期版本需明确执行 sh install.sh --migrate-legacy。
- 离线时先核对完整文件 SHA256，再运行 sh install.sh 或 sh upgrade.sh。只读检查用 sh install.sh --check。
- liveguard version、status、logs、diagnose 分别查看版本、状态、日志和原本的本机自检。服务支持 start、stop、restart。pause 和 resume 控制暂停，保留原有授权。
- liveguard check 和 liveguard upgrade 默认只查询正式版。若尚无正式版，latest 可能返回 404。指定候选用 liveguard check 2.0.3 或 liveguard upgrade 2.0.3。已安装相同版本时不升级。仅有 uclient-fetch 的固件请用固定摘要安装行升级。
- liveguard rollback 恢复上一次常规升级的程序、配置和服务状态。首次安装、已消费或损坏的备份不能回滚。早期特殊迁移保留原专用备份。升级时需为备份另留空间。
- liveguard uninstall 清除本软件、配置、运行日志和受管回滚副本。liveguard uninstall --keep 将配置和日志另存至终端显示的目录。历史人工备份保留。
- 未部署镜像。若管理员提供可信 HTTPS 根地址，可在已校验的引导器执行前设置 LG_MIRROR，官方工件下载失败才尝试同一版本和摘要。首次引导不可达时请用离线工件。

## 构建

在项目根目录执行 LG_PUBLIC=1 sh scripts/build-release.sh。使用 python3 -B tests/v2-cases.py、python3 -B tests/udp-cases.py、/bin/dash tests/online.sh 复测。发行测试使用隔离文件系统和模拟服务，不接触生产设备。
