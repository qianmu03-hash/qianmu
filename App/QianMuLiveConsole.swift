import UIKit

/// 主页实时框：当前状态 + 最近一条实时日志 + 出错时的解决引导。
///
/// 设计上只做「看得懂、点得动」的最小闭环：状态灯反映运行状态，日志只留最新一条，
/// 命中错误关键词时在下方浮出一条橙色建议，点按钮可以看完整步骤或翻完整日志。
final class QianMuLiveConsole: UIView {

    struct Hint {
        let key: String
        let title: String
        let advice: String
    }

    private let dot = UIView()
    private let statusLabel = UILabel()
    private let logLabel = UILabel()
    private let logButton = UIButton(type: .system)
    private let hintBox = UIStackView()
    private let hintIcon = UIImageView()
    private let hintTitle = UILabel()
    private let hintAdvice = UILabel()
    private let hintButton = UIButton(type: .system)
    private let fixButton = UIButton(type: .system)
    private var hint: Hint?

    /// 打开完整日志
    var onOpenLog: (() -> Void)?
    /// 点「去解决」
    var onSelectHint: ((Hint) -> Void)?
    /// 一键诊断
    var onDiagnose: (() -> Void)?
    /// 立即修复当前问题
    var onAutoFix: ((Hint) -> Void)?

    override init(frame: CGRect) {
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false
        QianMuTheme.styleCard(self, radius: 20)

        dot.translatesAutoresizingMaskIntoConstraints = false
        dot.backgroundColor = QianMuTheme.accentSoft
        dot.layer.cornerRadius = 4

        let heading = UILabel()
        heading.text = "实时状态"
        heading.font = .systemFont(ofSize: 12, weight: .semibold)
        heading.textColor = QianMuTheme.textSecondary

        logButton.setTitle("日志 ›", for: .normal)
        logButton.titleLabel?.font = .systemFont(ofSize: 12, weight: .medium)
        logButton.setTitleColor(QianMuTheme.accentSoft, for: .normal)
        logButton.addTarget(self, action: #selector(openLog), for: .touchUpInside)

        let headerRow = UIStackView(arrangedSubviews: [dot, heading, UIView(), logButton])
        headerRow.axis = .horizontal
        headerRow.alignment = .center
        headerRow.spacing = 8

        statusLabel.text = "等待启动"
        statusLabel.font = .systemFont(ofSize: 17, weight: .semibold)
        statusLabel.textColor = QianMuTheme.textPrimary
        statusLabel.numberOfLines = 2

        logLabel.text = "启动后会在这里显示实时进度"
        logLabel.font = .monospacedSystemFont(ofSize: 11.5, weight: .regular)
        logLabel.textColor = QianMuTheme.textSecondary
        logLabel.numberOfLines = 2
        logLabel.lineBreakMode = .byTruncatingHead

        hintIcon.image = UIImage(systemName: "exclamationmark.triangle.fill")
        hintIcon.tintColor = UIColor(red: 1.0, green: 0.68, blue: 0.24, alpha: 1)
        hintIcon.contentMode = .scaleAspectFit
        hintIcon.translatesAutoresizingMaskIntoConstraints = false

        hintTitle.font = .systemFont(ofSize: 13, weight: .semibold)
        hintTitle.textColor = UIColor(red: 1.0, green: 0.82, blue: 0.55, alpha: 1)

        hintAdvice.font = .systemFont(ofSize: 11.5)
        hintAdvice.textColor = QianMuTheme.textSecondary
        hintAdvice.numberOfLines = 3

        let hintText = UIStackView(arrangedSubviews: [hintTitle, hintAdvice])
        hintText.axis = .vertical
        hintText.spacing = 3

        hintButton.setTitle("去解决", for: .normal)
        hintButton.titleLabel?.font = .systemFont(ofSize: 12.5, weight: .semibold)
        hintButton.setTitleColor(UIColor(red: 1.0, green: 0.78, blue: 0.45, alpha: 1), for: .normal)
        hintButton.addTarget(self, action: #selector(selectHint), for: .touchUpInside)

        hintBox.axis = .horizontal
        hintBox.alignment = .center
        hintBox.spacing = 10
        hintBox.isLayoutMarginsRelativeArrangement = true
        hintBox.directionalLayoutMargins = NSDirectionalEdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12)
        hintBox.backgroundColor = UIColor(red: 1.0, green: 0.62, blue: 0.2, alpha: 0.13)
        hintBox.layer.cornerRadius = 12
        hintBox.layer.cornerCurve = .continuous
        hintBox.addArrangedSubview(hintIcon)
        hintBox.addArrangedSubview(hintText)
        hintBox.addArrangedSubview(hintButton)
        hintBox.isHidden = true

        let diagnoseButton = UIButton(type: .system)
        var diagnoseConfig = UIButton.Configuration.filled()
        diagnoseConfig.title = "一键诊断"
        diagnoseConfig.image = UIImage(systemName: "stethoscope")
        diagnoseConfig.imagePadding = 6
        diagnoseConfig.baseBackgroundColor = QianMuTheme.accent
        diagnoseConfig.baseForegroundColor = .white
        diagnoseConfig.cornerStyle = .large
        diagnoseConfig.contentInsets = NSDirectionalEdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12)
        diagnoseConfig.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var outgoing = incoming
            outgoing.font = UIFont.systemFont(ofSize: 14, weight: .semibold)
            return outgoing
        }
        diagnoseButton.configuration = diagnoseConfig
        diagnoseButton.addTarget(self, action: #selector(diagnoseTapped), for: .touchUpInside)

        var fixConfig = UIButton.Configuration.tinted()
        fixConfig.title = "立即修复"
        fixConfig.image = UIImage(systemName: "wrench.and.screwdriver.fill")
        fixConfig.imagePadding = 6
        fixConfig.baseForegroundColor = UIColor(red: 1.0, green: 0.78, blue: 0.45, alpha: 1)
        fixConfig.cornerStyle = .large
        fixConfig.contentInsets = diagnoseConfig.contentInsets
        fixButton.configuration = fixConfig
        fixButton.addTarget(self, action: #selector(fixTapped), for: .touchUpInside)
        fixButton.isHidden = true

        let actionRow = UIStackView(arrangedSubviews: [diagnoseButton, fixButton])
        actionRow.axis = .horizontal
        actionRow.distribution = .fillEqually
        actionRow.spacing = 10

        let stack = UIStackView(arrangedSubviews: [headerRow, statusLabel, logLabel, hintBox, actionRow])
        stack.axis = .vertical
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 14),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -14),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            dot.widthAnchor.constraint(equalToConstant: 8),
            dot.heightAnchor.constraint(equalToConstant: 8),
            hintIcon.widthAnchor.constraint(equalToConstant: 18),
            hintIcon.heightAnchor.constraint(equalToConstant: 18)
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    // MARK: - 外部接口

    func setStatus(_ text: String, running: Bool) {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.setStatus(text, running: running) }
            return
        }
        let value = text.isEmpty ? "等待启动" : text
        statusLabel.text = value
        dot.backgroundColor = running ? QianMuTheme.accentSoft : resolvedDotColor(for: value)
        if running { clearHint() }
    }

    /// 收一条实时日志：只留最新一条，命中关键词就浮出建议
    func append(_ message: String) {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.append(message) }
            return
        }
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !Self.isNoise(trimmed) else { return }
        logLabel.text = trimmed
        if let matched = Self.diagnose(trimmed) { show(matched) }
    }

    /// 当前网络是否连着 Wi-Fi；没连时直接在框里提醒，不等用户去点诊断
    func reportWiFi(connected: Bool) {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.reportWiFi(connected: connected) }
            return
        }
        if connected {
            if hint?.key == "wifi-off" { clearHint() }
        } else {
            show(Hint(key: "wifi-off",
                title: "手机还没连车机 Wi‑Fi",
                advice: "现在走的是蜂窝流量。请到系统 Wi‑Fi 里连接车机／盒子热点，连上再启动。"))
        }
    }

    /// HTTP 请求、空字节回执这类日志对用户没有意义，不占实时框的位置
    private static func isNoise(_ line: String) -> Bool {
        let lower = line.lowercased()
        let markers = ["post /", "get /", "put /", "http/1", "http/2", "[0 字节]", "content-length"]
        return markers.contains { lower.contains($0) }
    }

    // MARK: - 内部

    private func resolvedDotColor(for status: String) -> UIColor {
        if status.contains("失败") || status.contains("错误") || status.contains("未连接") {
            return UIColor(red: 1.0, green: 0.45, blue: 0.4, alpha: 1)
        }
        if status.contains("准备") || status.contains("就绪") || status.contains("已连接") {
            return QianMuFollow.green
        }
        return QianMuTheme.accentSoft
    }

    private func show(_ matched: Hint) {
        guard hint?.key != matched.key else { return }
        hint = matched
        hintTitle.text = matched.title
        hintAdvice.text = matched.advice
        hintBox.isHidden = false
        fixButton.isHidden = false
    }

    private func clearHint() {
        hint = nil
        hintBox.isHidden = true
        fixButton.isHidden = true
    }

    @objc private func openLog() { onOpenLog?() }
    @objc private func diagnoseTapped() { onDiagnose?() }
    @objc private func fixTapped() { if let hint { onAutoFix?(hint) } }

    @objc private func selectHint() {
        guard let hint else { return }
        onSelectHint?(hint)
    }

    // MARK: - 诊断规则

    private struct Rule {
        let all: [String]
        let hint: Hint
    }

    private static let rules: [Rule] = [
        Rule(all: ["mfi"], hint: Hint(
            key: "mfi",
            title: "缺少 MFi 身份",
            advice: "设置里导入 MFi 身份（p7b / cer / p8），或安装带身份的安装包后再试。")),
        Rule(all: ["身份", "失败"], hint: Hint(
            key: "mfi",
            title: "缺少 MFi 身份",
            advice: "设置里导入 MFi 身份（p7b / cer / p8），或安装带身份的安装包后再试。")),
        Rule(all: ["无法加入"], hint: Hint(
            key: "wifi",
            title: "Wi-Fi 没连上",
            advice: "先到系统 Wi-Fi 里连车机／盒子热点，连不上时关掉蜂窝和 VPN，再回来点启动。")),
        Rule(all: ["wi-fi", "超时"], hint: Hint(
            key: "wifi",
            title: "Wi-Fi 连接超时",
            advice: "确认热点名称与预设一致（如 HIKVISION-F6-GWRU），必要时重新输入密码。")),
        Rule(all: ["热点"], hint: Hint(
            key: "wifi",
            title: "热点信息要核对",
            advice: "确认车机热点已开、名称密码与预设一致；5GHz 连不上时改用 2.4GHz。")),
        Rule(all: ["花屏"], hint: Hint(
            key: "corrupt",
            title: "画面花屏",
            advice: "先停止投屏再重新开始；还花就到设置里把画面尺寸和帧率改小一档（尺寸须为偶数）。")),
        Rule(all: ["有画面没声音"], hint: Hint(
            key: "nosound",
            title: "有画面没声音",
            advice: "先确认车机音量与媒体源选了本通道；若手机正在用蓝牙放歌，iOS 把声音交给了蓝牙，就不会有声音送过来——断开手机蓝牙再重投。")),
        Rule(all: ["没有音频在播放"], hint: Hint(
            key: "nomedia",
            title: "没有声音属正常",
            advice: "当前没有音乐在播、也没有导航播报或 Siri，没有声音流是正常的，不是故障。")),
        Rule(all: ["本地网络"], hint: Hint(
            key: "localnet",
            title: "本地网络权限没给",
            advice: "到系统设置 → 隐私与安全性 → 本地网络，允许 QianMu；iOS 18 之后这项必须开，否则连不上设备。")),
        Rule(all: ["关键帧"], hint: Hint(
            key: "keyframe",
            title: "正在等车机回画面",
            advice: "车机在等关键帧，通常几秒内自己恢复；反复出现就降一档分辨率或帧率。")),
        Rule(all: ["重新签发"], hint: Hint(
            key: "sign",
            title: "签名或激活问题",
            advice: "用你的签名工具重新签一次覆盖安装；提示激活相关时把请求码发给签发方。")),
        Rule(all: ["车机没有连过来"], hint: Hint(
            key: "carlife-wire",
            title: "车机没连过来",
            advice: "确认车机 CarLife 打开了无线连接、手机和车机在同一 Wi-Fi。原厂只有有线 CarLife 的车机不会主动连，需要 CarLife 转 CarPlay 的无线盒子。")),
        Rule(all: ["carlife", "失败"], hint: Hint(
            key: "carlife",
            title: "CarLife 没响应",
            advice: "先在车机打开 CarLife，等它进入等待界面，再回到 QianMu 启动。")),
        Rule(all: ["carlife", "超时"], hint: Hint(
            key: "carlife",
            title: "CarLife 连接超时",
            advice: "检查车机 IP 与端口是否和 QianMu 里填的一致，车机和手机需在同一热点下。")),
        Rule(all: ["carlink"], hint: Hint(
            key: "carlink",
            title: "CarLink 中继未就绪",
            advice: "确认车机已运行 CarLink 中继，再重新开始投屏；中途断开需重启中继。")),
        Rule(all: ["h.265", "不支持"], hint: Hint(
            key: "codec",
            title: "车机不支持 H.265",
            advice: "在设置里把编码改成 H.264，再用 720P / 30 FPS 重启投屏。")),
        Rule(all: ["h.265", "忽略"], hint: Hint(
            key: "codec",
            title: "车机不支持 H.265",
            advice: "在设置里把编码改成 H.264，再用 720P / 30 FPS 重启投屏。")),
        Rule(all: ["hevc", "不支持"], hint: Hint(
            key: "codec",
            title: "车机不支持 H.265",
            advice: "在设置里把编码改成 H.264，再用 720P / 30 FPS 重启投屏。")),
        Rule(all: ["浏览器", "不支持"], hint: Hint(
            key: "browser",
            title: "车机浏览器解不了这个画面",
            advice: "改 720P / 30 FPS 再试；仍不行就用 CarLife 或 CarLink 通道。")),
        Rule(all: ["无法解码"], hint: Hint(
            key: "browser",
            title: "车机解不了当前画面",
            advice: "把分辨率降到 720P、帧率 30 FPS，编码切 H.264 后重启。")),
        Rule(all: ["签名"], hint: Hint(
            key: "sign",
            title: "签名可能过期",
            advice: "用你的签名工具重新签一次并覆盖安装，免费证书 7 天到期会中断投屏。")),
        Rule(all: ["配对", "失败"], hint: Hint(
            key: "ble",
            title: "蓝牙配对失败",
            advice: "先在系统蓝牙里忽略旧设备，保持屏幕常亮重新配对一次。")),
        Rule(all: ["掉帧"], hint: Hint(
            key: "perf",
            title: "画面掉帧",
            advice: "降一档分辨率或切 30 FPS；同时关闭手机省电模式。")),
        Rule(all: ["卡顿"], hint: Hint(
            key: "perf",
            title: "画面卡顿",
            advice: "降一档分辨率或切 30 FPS；确认手机没有在后台下载大文件。")),
        Rule(all: ["失败"], hint: Hint(
            key: "generic",
            title: "这一步没成功",
            advice: "点「日志」看详细原因；多数是 Wi-Fi 没连上或车机端 App 没打开。")),
        Rule(all: ["error"], hint: Hint(
            key: "generic",
            title: "这一步没成功",
            advice: "点「日志」看详细原因；多数是 Wi-Fi 没连上或车机端 App 没打开。"))
    ]

    private static func diagnose(_ message: String) -> Hint? {
        let lower = message.lowercased()
        for rule in rules where rule.all.allSatisfy({ lower.contains($0) }) {
            return rule.hint
        }
        return nil
    }
}