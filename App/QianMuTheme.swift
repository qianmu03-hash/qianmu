import UIKit

// MARK: - 千慕配色（深蓝主题）
//
// 整套界面原本用系统色（systemGroupedBackground / systemBlue），在 iPhone 深色模式下
// 呈现为近黑底。这里统一换成「千慕蓝」：深海蓝渐变底 + 蓝调卡片 + 亮蓝主色，
// 深色模式下也不会再出现纯黑背景。

extension UIColor {
    /// 0xRRGGBB
    convenience init(qianmu value: UInt32, alpha: CGFloat = 1) {
        self.init(red: CGFloat((value >> 16) & 0xFF) / 255,
                  green: CGFloat((value >> 8) & 0xFF) / 255,
                  blue: CGFloat(value & 0xFF) / 255,
                  alpha: alpha)
    }
}

enum QianMuTheme {
    /// 页面底色（渐变中段）
    static let background = UIColor(qianmu: 0x061120)
    /// 渐变顶部，略带蓝光
    static let backgroundTop = UIColor(qianmu: 0x0C2240)
    /// 渐变底部，压暗收口
    static let backgroundDeep = UIColor(qianmu: 0x030913)
    /// 卡片填充
    static let card = UIColor(qianmu: 0x0E2138)
    /// 卡片描边
    static let stroke = UIColor(qianmu: 0x1E4570)
    /// 主色：千慕蓝
    static let accent = UIColor(qianmu: 0x2E7BFF)
    /// 主色浅调
    static let accentSoft = UIColor(qianmu: 0x74AFFF)
    static let textPrimary = UIColor(qianmu: 0xF2F8FF)
    static let textSecondary = UIColor(qianmu: 0xA6BEDB)
    static let separator = UIColor(qianmu: 0x18334F)

    /// 全局外观：导航栏、列表、开关、分段控件统一到蓝色主题
    static func applyGlobalAppearance() {
        let navigation = UINavigationBarAppearance()
        navigation.configureWithOpaqueBackground()
        navigation.backgroundColor = backgroundDeep
        navigation.shadowColor = .clear
        navigation.titleTextAttributes = [
            .foregroundColor: textPrimary,
            .font: UIFont.systemFont(ofSize: 17, weight: .semibold)
        ]
        navigation.largeTitleTextAttributes = [
            .foregroundColor: textPrimary,
            .font: UIFont.systemFont(ofSize: 34, weight: .bold)
        ]
        let bar = UINavigationBar.appearance()
        bar.standardAppearance = navigation
        bar.compactAppearance = navigation
        bar.scrollEdgeAppearance = navigation
        bar.tintColor = accent

        UITableView.appearance().backgroundColor = background
        UITableView.appearance().separatorColor = separator
        UITableViewCell.appearance().backgroundColor = card
        UICollectionView.appearance().backgroundColor = background

        UISwitch.appearance().onTintColor = accent
        UISlider.appearance().minimumTrackTintColor = accent
        UISegmentedControl.appearance().selectedSegmentTintColor = accent
        UISegmentedControl.appearance().setTitleTextAttributes([.foregroundColor: textPrimary], for: .selected)
        UISegmentedControl.appearance().setTitleTextAttributes([.foregroundColor: textSecondary], for: .normal)
        UIToolbar.appearance().backgroundColor = backgroundDeep
        UITextField.appearance().tintColor = accent
        UITextView.appearance().tintColor = accent
    }

    /// 卡片统一处理：蓝底 + 细描边 + 连续圆角
    static func styleCard(_ view: UIView, radius: CGFloat = 20) {
        view.backgroundColor = card
        view.layer.cornerRadius = radius
        view.layer.cornerCurve = .continuous
        view.layer.borderWidth = 1 / UIScreen.main.scale
        view.layer.borderColor = stroke.cgColor
    }

    /// 在页面最底层铺一张深蓝渐变（含左上角蓝色光晕）
    static func installBackdrop(in view: UIView) {
        let tag = 0x514D42 // "QM"
        guard view.viewWithTag(tag) == nil else { return }
        let backdrop = QianMuBackdropView()
        backdrop.tag = tag
        backdrop.translatesAutoresizingMaskIntoConstraints = false
        view.insertSubview(backdrop, at: 0)
        NSLayoutConstraint.activate([
            backdrop.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            backdrop.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            backdrop.topAnchor.constraint(equalTo: view.topAnchor),
            backdrop.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
    }

    /// 品牌图标块：圆角方块 + 蓝渐变 + 白色车形，页头左侧的「标识」
    static func brandTile(size: CGFloat = 54) -> UIView {
        let tile = QianMuBrandTile(size: size)
        return tile
    }

    /// 给 UITableViewController 铺深蓝底（不能直接往 tableView 里插子视图）
    static func installTableBackdrop(in tableView: UITableView) {
        tableView.backgroundColor = background
        tableView.separatorColor = separator
        let backdrop = QianMuBackdropView()
        backdrop.frame = tableView.bounds
        backdrop.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        tableView.backgroundView = backdrop
    }
}

/// 页头品牌标识
final class QianMuBrandTile: UIView {
    private let gradient = CAGradientLayer()
    private let glyph = UIImageView()

    init(size: CGFloat) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        widthAnchor.constraint(equalToConstant: size).isActive = true
        heightAnchor.constraint(equalToConstant: size).isActive = true
        layer.cornerRadius = size * 0.29
        layer.cornerCurve = .continuous
        layer.masksToBounds = true

        gradient.colors = [UIColor(qianmu: 0x3E8BFF).cgColor, UIColor(qianmu: 0x1647A8).cgColor]
        gradient.startPoint = CGPoint(x: 0.1, y: 0)
        gradient.endPoint = CGPoint(x: 0.9, y: 1)
        layer.addSublayer(gradient)

        glyph.image = UIImage(systemName: "car.side.fill",
                              withConfiguration: UIImage.SymbolConfiguration(pointSize: size * 0.46, weight: .semibold))
        glyph.tintColor = .white
        glyph.contentMode = .scaleAspectFit
        glyph.translatesAutoresizingMaskIntoConstraints = false
        addSubview(glyph)
        NSLayoutConstraint.activate([
            glyph.centerXAnchor.constraint(equalTo: centerXAnchor),
            glyph.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])

        layer.shadowColor = UIColor(qianmu: 0x2E7BFF).cgColor
        layer.shadowOpacity = 0.45
        layer.shadowRadius = 14
        layer.shadowOffset = CGSize(width: 0, height: 6)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func layoutSubviews() {
        super.layoutSubviews()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        gradient.frame = bounds
        CATransaction.commit()
    }
}

/// 深蓝渐变底 + 左上光晕，随尺寸自动跟随
final class QianMuBackdropView: UIView {
    private let gradient = CAGradientLayer()
    private let glow = CAGradientLayer()

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        backgroundColor = QianMuTheme.background

        gradient.colors = [QianMuTheme.backgroundTop.cgColor,
                           QianMuTheme.background.cgColor,
                           QianMuTheme.backgroundDeep.cgColor]
        gradient.locations = [0, 0.42, 1]
        gradient.startPoint = CGPoint(x: 0.12, y: 0)
        gradient.endPoint = CGPoint(x: 0.88, y: 1)
        layer.addSublayer(gradient)

        glow.type = .radial
        glow.colors = [QianMuTheme.accent.withAlphaComponent(0.30).cgColor, UIColor.clear.cgColor]
        glow.locations = [0, 1]
        glow.startPoint = CGPoint(x: 0.18, y: 0.04)
        glow.endPoint = CGPoint(x: 0.92, y: 0.55)
        layer.addSublayer(glow)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        gradient.frame = bounds
        glow.frame = bounds
        CATransaction.commit()
    }
}
