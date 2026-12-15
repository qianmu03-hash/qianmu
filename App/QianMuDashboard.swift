import UIKit

/// 主页背景：白色型格实车氛围照 + 千慕蓝色调遮罩。
/// 图片只负责氛围，可读性和色调统一都交给上层的渐变遮罩，
/// 所以以后换背景图只要替换 Support/home-hero.jpg，不用改任何颜色。
final class QianMuHomeBackdrop: UIView {

    static let imageName = "home-hero"

    private let imageView = UIImageView()
    private let scrimLayer = CAGradientLayer()
    private let tintLayer = CAGradientLayer()

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        clipsToBounds = true
        backgroundColor = QianMuTheme.backgroundDeep

        imageView.image = UIImage(named: QianMuHomeBackdrop.imageName)
        imageView.contentMode = .scaleAspectFill
        imageView.clipsToBounds = true
        imageView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(imageView)

        // 上下压暗：顶部给标题留干净的深蓝，底部让 dock 与横条不抢图
        scrimLayer.colors = [
            QianMuTheme.backgroundDeep.withAlphaComponent(0.94).cgColor,
            QianMuTheme.backgroundTop.withAlphaComponent(0.52).cgColor,
            QianMuTheme.background.withAlphaComponent(0.26).cgColor,
            QianMuTheme.backgroundDeep.withAlphaComponent(0.90).cgColor
        ]
        scrimLayer.locations = [0, 0.26, 0.54, 1]
        layer.addSublayer(scrimLayer)

        // 色调适配：把车灯与环境光收进千慕蓝，避免原图偏灰偏冷
        tintLayer.colors = [
            QianMuTheme.accent.withAlphaComponent(0.10).cgColor,
            UIColor.clear.cgColor,
            QianMuTheme.accentSoft.withAlphaComponent(0.07).cgColor
        ]
        tintLayer.locations = [0, 0.48, 1]
        layer.addSublayer(tintLayer)

        NSLayoutConstraint.activate([
            imageView.topAnchor.constraint(equalTo: topAnchor),
            imageView.bottomAnchor.constraint(equalTo: bottomAnchor),
            imageView.leadingAnchor.constraint(equalTo: leadingAnchor),
            imageView.trailingAnchor.constraint(equalTo: trailingAnchor)
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func layoutSubviews() {
        super.layoutSubviews()
        scrimLayer.frame = bounds
        tintLayer.frame = bounds
    }
}

/// 主页仪表台用的球形容器：外层渐变球 + 呼吸光环，内部可放任意控件（这里是启动按钮）
final class QianMuOrbView: UIView {

    private let gradientLayer = CAGradientLayer()
    private let ringLayer = CAShapeLayer()
    private let haloLayer = CAShapeLayer()
    private var pulsing = false

    override init(frame: CGRect) {
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = .clear
        isUserInteractionEnabled = true

        gradientLayer.colors = [
            UIColor(red: 0.18, green: 0.48, blue: 1.0, alpha: 1).cgColor,
            UIColor(red: 0.02, green: 0.09, blue: 0.20, alpha: 1).cgColor
        ]
        gradientLayer.startPoint = CGPoint(x: 0.18, y: 0.0)
        gradientLayer.endPoint = CGPoint(x: 0.82, y: 1.0)
        layer.addSublayer(gradientLayer)

        haloLayer.fillColor = UIColor.clear.cgColor
        haloLayer.strokeColor = UIColor(red: 0.45, green: 0.69, blue: 1.0, alpha: 0.28).cgColor
        haloLayer.lineWidth = 10
        haloLayer.opacity = 0.9
        layer.addSublayer(haloLayer)

        ringLayer.fillColor = UIColor.clear.cgColor
        ringLayer.strokeColor = UIColor(red: 0.45, green: 0.69, blue: 1.0, alpha: 0.55).cgColor
        ringLayer.lineWidth = 1.5
        layer.addSublayer(ringLayer)

        layer.shadowColor = UIColor(red: 0.18, green: 0.48, blue: 1.0, alpha: 1).cgColor
        layer.shadowOpacity = 0.45
        layer.shadowRadius = 26
        layer.shadowOffset = CGSize(width: 0, height: 12)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func layoutSubviews() {
        super.layoutSubviews()
        let radius = min(bounds.width, bounds.height) / 2
        layer.cornerRadius = radius
        layer.cornerCurve = .continuous
        gradientLayer.frame = bounds
        gradientLayer.cornerRadius = radius
        ringLayer.frame = bounds
        ringLayer.path = UIBezierPath(ovalIn: bounds.insetBy(dx: 5, dy: 5)).cgPath
        haloLayer.frame = bounds
        haloLayer.path = UIBezierPath(ovalIn: bounds.insetBy(dx: -4, dy: -4)).cgPath
    }

    func startBreathing() {
        guard !pulsing else { return }
        pulsing = true
        let animation = CABasicAnimation(keyPath: "opacity")
        animation.fromValue = 0.15
        animation.toValue = 0.9
        animation.duration = 1.6
        animation.autoreverses = true
        animation.repeatCount = .infinity
        haloLayer.add(animation, forKey: "breathe")
    }

    func stopBreathing() {
        pulsing = false
        haloLayer.removeAnimation(forKey: "breathe")
    }
}

/// 主页底部的快捷方块（CarLife / CarLink / 浏览器）
final class QianMuDockButton: UIButton {

    init(symbol: String, title: String) {
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        var config = UIButton.Configuration.plain()
        config.image = UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 20, weight: .semibold))
        config.title = title
        config.imagePlacement = .top
        config.imagePadding = 10
        config.baseForegroundColor = UIColor(red: 0.93, green: 0.96, blue: 1.0, alpha: 1)
        config.contentInsets = NSDirectionalEdgeInsets(top: 16, leading: 6, bottom: 16, trailing: 6)
        config.background.backgroundColor = UIColor(red: 0.055, green: 0.13, blue: 0.22, alpha: 0.82)
        config.background.cornerRadius = 18
        config.background.strokeColor = UIColor(red: 0.118, green: 0.271, blue: 0.439, alpha: 0.9)
        config.background.strokeWidth = 1
        config.titleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
            var outgoing = incoming
            outgoing.font = UIFont.systemFont(ofSize: 12, weight: .medium)
            return outgoing
        }
        configuration = config
        heightAnchor.constraint(equalToConstant: 86).isActive = true
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    /// 当前通道高亮：让用户一眼看出画面正从哪条通道送出去
    func setActive(_ active: Bool) {
        guard var config = configuration else { return }
        config.background.strokeColor = active
            ? QianMuTheme.accentSoft
            : UIColor(red: 0.118, green: 0.271, blue: 0.439, alpha: 0.9)
        config.background.strokeWidth = active ? 1.6 : 1
        config.background.backgroundColor = active
            ? UIColor(red: 0.09, green: 0.22, blue: 0.38, alpha: 0.95)
            : UIColor(red: 0.055, green: 0.13, blue: 0.22, alpha: 0.82)
        configuration = config
    }
}

/// 底部抽屉：把原来铺在主页上的卡片收进来
final class QianMuDetailSheet: UIViewController {

    private let sheetTitle: String
    private let content: [UIView]

    init(title: String, content: [UIView]) {
        self.sheetTitle = title
        self.content = content
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.024, green: 0.067, blue: 0.125, alpha: 1)

        let titleLabel = UILabel()
        titleLabel.text = sheetTitle
        titleLabel.font = .systemFont(ofSize: 20, weight: .semibold)
        titleLabel.textColor = UIColor(red: 0.95, green: 0.97, blue: 1.0, alpha: 1)

        let stack = UIStackView(arrangedSubviews: [titleLabel] + content)
        stack.axis = .vertical
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false

        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.alwaysBounceVertical = true
        view.addSubview(scroll)
        scroll.addSubview(stack)

        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 20),
            scroll.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -28),
            stack.leadingAnchor.constraint(equalTo: scroll.frameLayoutGuide.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: scroll.frameLayoutGuide.trailingAnchor, constant: -20)
        ])

        if let sheet = sheetPresentationController {
            sheet.detents = [.medium(), .large()]
            sheet.prefersGrabberVisible = true
            sheet.preferredCornerRadius = 26
        }
    }
}