import UIKit

/// 公众号「粤型社」引导：主页常驻横条 + 首次启动/点击横条的二维码弹窗
enum QianMuFollow {
    static let accountName = "粤型社"
    static let firstLaunchKey = "QianMu.didShowMPFollow.v1"
    /// 公众号文章：在微信里打开后可直接点文章顶部的公众号卡片关注，比复制名称少一步
    static let articleURL = URL(string: "https://mp.weixin.qq.com/s/L3souhQhH6Vd6wBBiHqabQ")!
    static let green = UIColor(red: 0.027, green: 0.757, blue: 0.376, alpha: 1) // #07C160
    static let card = UIColor(red: 0.055, green: 0.13, blue: 0.22, alpha: 0.92)
    static let stroke = UIColor(red: 0.118, green: 0.271, blue: 0.439, alpha: 0.9)

    static var qrImage: UIImage? {
        UIImage(named: "qr-yxs") ?? UIImage(named: "qr-yxs.png")
    }

    /// 优先用微信打开文章（公众号卡片只在微信内置浏览器里出现）
    static func openArticle(from controller: UIViewController) {
        let url = articleURL
        let wechat = URL(string: "weixin://")!
        if UIApplication.shared.canOpenURL(wechat) {
            UIApplication.shared.open(url, options: [:]) { ok in
                guard !ok else { return }
                UIApplication.shared.open(url)
            }
            return
        }
        UIApplication.shared.open(url) { ok in
            guard !ok else { return }
            let alert = UIAlertController(
                title: "没能打开文章",
                message: "可复制链接到微信里打开：\(url.absoluteString)",
                preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "复制链接", style: .default) { _ in
                UIPasteboard.general.string = url.absoluteString
            })
            alert.addAction(UIAlertAction(title: "好", style: .cancel))
            controller.present(alert, animated: true)
        }
    }
}

/// 主页常驻的公众号引导横条
final class QianMuFollowBar: UIControl {

    override init(frame: CGRect) {
        super.init(frame: frame)
        translatesAutoresizingMaskIntoConstraints = false
        backgroundColor = QianMuFollow.card
        layer.cornerRadius = 18
        layer.cornerCurve = .continuous
        layer.borderWidth = 1
        layer.borderColor = QianMuFollow.green.withAlphaComponent(0.55).cgColor

        let qr = UIImageView(image: QianMuFollow.qrImage)
        qr.contentMode = .scaleAspectFill
        qr.clipsToBounds = true
        qr.layer.cornerRadius = 10
        qr.backgroundColor = .white
        qr.translatesAutoresizingMaskIntoConstraints = false

        let title = UILabel()
        title.text = "关注公众号 · 粤型社"
        title.font = .systemFont(ofSize: 14, weight: .semibold)
        title.textColor = UIColor(red: 0.95, green: 0.97, blue: 1, alpha: 1)

        let subtitle = UILabel()
        subtitle.text = "上车教程 · 适配进度 · 版本更新"
        subtitle.font = .systemFont(ofSize: 11.5, weight: .regular)
        subtitle.textColor = UIColor(red: 0.65, green: 0.75, blue: 0.88, alpha: 1)

        let textStack = UIStackView(arrangedSubviews: [title, subtitle])
        textStack.axis = .vertical
        textStack.spacing = 3

        let pill = UILabel()
        pill.text = "关注"
        pill.font = .systemFont(ofSize: 13, weight: .semibold)
        pill.textColor = .white
        pill.textAlignment = .center
        pill.backgroundColor = QianMuFollow.green
        pill.layer.cornerRadius = 15
        pill.layer.cornerCurve = .continuous
        pill.clipsToBounds = true
        pill.translatesAutoresizingMaskIntoConstraints = false

        let row = UIStackView(arrangedSubviews: [qr, textStack, pill])
        row.axis = .horizontal
        row.alignment = .center
        row.spacing = 12
        row.translatesAutoresizingMaskIntoConstraints = false
        addSubview(row)

        NSLayoutConstraint.activate([
            heightAnchor.constraint(greaterThanOrEqualToConstant: 68),
            row.topAnchor.constraint(equalTo: topAnchor, constant: 12),
            row.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -12),
            row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14),
            row.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14),
            qr.widthAnchor.constraint(equalToConstant: 44),
            qr.heightAnchor.constraint(equalToConstant: 44),
            pill.widthAnchor.constraint(equalToConstant: 52),
            pill.heightAnchor.constraint(equalToConstant: 30)
        ])
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
}

/// 公众号二维码弹窗（overFullScreen，自带半透明遮罩）
final class QianMuFollowViewController: UIViewController {

    private let card = UIView()
    private let qrView = UIImageView(image: QianMuFollow.qrImage)

    override init(nibName nibNameOrNil: String?, bundle nibBundleOrNil: Bundle?) {
        super.init(nibName: nibNameOrNil, bundle: nibBundleOrNil)
        modalPresentationStyle = .overFullScreen
        modalTransitionStyle = .crossDissolve
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor.black.withAlphaComponent(0.6)

        let tap = UITapGestureRecognizer(target: self, action: #selector(close))
        tap.cancelsTouchesInView = false
        view.addGestureRecognizer(tap)

        card.translatesAutoresizingMaskIntoConstraints = false
        card.backgroundColor = UIColor(red: 0.047, green: 0.11, blue: 0.19, alpha: 1)
        card.layer.cornerRadius = 26
        card.layer.cornerCurve = .continuous
        card.layer.borderWidth = 1
        card.layer.borderColor = UIColor(red: 0.118, green: 0.271, blue: 0.439, alpha: 1).cgColor
        view.addSubview(card)

        let closeButton = UIButton(type: .system)
        closeButton.setImage(UIImage(systemName: "xmark.circle.fill"), for: .normal)
        closeButton.tintColor = UIColor(white: 1, alpha: 0.35)
        closeButton.translatesAutoresizingMaskIntoConstraints = false
        closeButton.addTarget(self, action: #selector(close), for: .touchUpInside)
        card.addSubview(closeButton)

        let icon = UIImageView(image: UIImage(systemName: "message.fill"))
        icon.tintColor = .white
        icon.contentMode = .scaleAspectFit
        let iconWrap = UIView()
        iconWrap.backgroundColor = QianMuFollow.green
        iconWrap.layer.cornerRadius = 22
        iconWrap.translatesAutoresizingMaskIntoConstraints = false
        icon.translatesAutoresizingMaskIntoConstraints = false
        iconWrap.addSubview(icon)

        let title = UILabel()
        title.text = "关注公众号 · 粤型社"
        title.font = .systemFont(ofSize: 19, weight: .bold)
        title.textColor = UIColor(red: 0.95, green: 0.97, blue: 1, alpha: 1)
        title.textAlignment = .center

        let subtitle = UILabel()
        subtitle.text = "软件免费，教程和更新都在公众号"
        subtitle.font = .systemFont(ofSize: 13)
        subtitle.textColor = UIColor(red: 0.65, green: 0.75, blue: 0.88, alpha: 1)
        subtitle.textAlignment = .center
        subtitle.numberOfLines = 0

        qrView.contentMode = .scaleAspectFit
        qrView.backgroundColor = .white
        qrView.layer.cornerRadius = 16
        qrView.clipsToBounds = true
        qrView.translatesAutoresizingMaskIntoConstraints = false
        qrView.isUserInteractionEnabled = true
        qrView.addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(saveQR)))

        let qrHint = UILabel()
        qrHint.text = "长按或点击二维码可保存，再到微信扫一扫"
        qrHint.font = .systemFont(ofSize: 11.5)
        qrHint.textColor = UIColor(red: 0.55, green: 0.66, blue: 0.8, alpha: 1)
        qrHint.textAlignment = .center
        qrHint.numberOfLines = 0

        let articleButton = UIButton(type: .system)
        var articleConfig = UIButton.Configuration.filled()
        articleConfig.title = "打开文章 · 关注粤型社"
        articleConfig.image = UIImage(systemName: "link")
        articleConfig.imagePadding = 8
        articleConfig.baseBackgroundColor = QianMuFollow.green
        articleConfig.baseForegroundColor = .white
        articleConfig.cornerStyle = .large
        articleConfig.contentInsets = NSDirectionalEdgeInsets(top: 15, leading: 18, bottom: 15, trailing: 18)
        articleButton.configuration = articleConfig
        articleButton.addTarget(self, action: #selector(openArticle), for: .touchUpInside)

        let copyButton = UIButton(type: .system)
        var copyConfig = UIButton.Configuration.tinted()
        copyConfig.title = "复制公众号名称「粤型社」"
        copyConfig.image = UIImage(systemName: "doc.on.doc")
        copyConfig.imagePadding = 8
        copyConfig.baseForegroundColor = UIColor(red: 0.8, green: 0.88, blue: 1, alpha: 1)
        copyConfig.cornerStyle = .large
        copyButton.configuration = copyConfig
        copyButton.addTarget(self, action: #selector(copyName), for: .touchUpInside)

        let saveButton = UIButton(type: .system)
        var saveConfig = UIButton.Configuration.tinted()
        saveConfig.title = "保存二维码到相册"
        saveConfig.image = UIImage(systemName: "square.and.arrow.down")
        saveConfig.imagePadding = 8
        saveConfig.baseForegroundColor = UIColor(red: 0.8, green: 0.88, blue: 1, alpha: 1)
        saveConfig.cornerStyle = .large
        saveButton.configuration = saveConfig
        saveButton.addTarget(self, action: #selector(saveQR), for: .touchUpInside)

        let laterButton = UIButton(type: .system)
        laterButton.setTitle("暂不关注", for: .normal)
        laterButton.titleLabel?.font = .systemFont(ofSize: 14)
        laterButton.setTitleColor(UIColor(white: 1, alpha: 0.45), for: .normal)
        laterButton.addTarget(self, action: #selector(close), for: .touchUpInside)

        let stack = UIStackView(arrangedSubviews: [iconWrap, title, subtitle, articleButton, qrView, qrHint, copyButton, saveButton, laterButton])
        stack.axis = .vertical
        stack.alignment = .center
        stack.spacing = 14
        stack.translatesAutoresizingMaskIntoConstraints = false
        card.addSubview(stack)

        NSLayoutConstraint.activate([
            card.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            card.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
            card.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),

            closeButton.topAnchor.constraint(equalTo: card.topAnchor, constant: 14),
            closeButton.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -14),
            closeButton.widthAnchor.constraint(equalToConstant: 30),
            closeButton.heightAnchor.constraint(equalToConstant: 30),

            stack.topAnchor.constraint(equalTo: card.topAnchor, constant: 26),
            stack.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -22),
            stack.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -24),

            iconWrap.widthAnchor.constraint(equalToConstant: 44),
            iconWrap.heightAnchor.constraint(equalToConstant: 44),
            icon.widthAnchor.constraint(equalToConstant: 24),
            icon.heightAnchor.constraint(equalToConstant: 24),

            qrView.widthAnchor.constraint(equalToConstant: 196),
            qrView.heightAnchor.constraint(equalToConstant: 196),

            articleButton.leadingAnchor.constraint(equalTo: stack.leadingAnchor),
            articleButton.trailingAnchor.constraint(equalTo: stack.trailingAnchor),
            copyButton.leadingAnchor.constraint(equalTo: stack.leadingAnchor),
            copyButton.trailingAnchor.constraint(equalTo: stack.trailingAnchor),
            saveButton.leadingAnchor.constraint(equalTo: stack.leadingAnchor),
            saveButton.trailingAnchor.constraint(equalTo: stack.trailingAnchor)
        ])
    }

    @objc private func close() {
        dismiss(animated: true)
    }

    @objc private func openArticle() {
        QianMuFollow.openArticle(from: self)
    }

    @objc private func copyName() {
        UIPasteboard.general.string = QianMuFollow.accountName
        let alert = UIAlertController(
            title: "已复制「\(QianMuFollow.accountName)」",
            message: "打开微信 → 右上角 + → 添加朋友 → 公众号，粘贴搜索后关注。",
            preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "知道了", style: .default) { [weak self] _ in
            self?.dismiss(animated: true)
        })
        present(alert, animated: true)
    }

    @objc private func saveQR() {
        guard let image = qrView.image else { return }
        UIImageWriteToSavedPhotosAlbum(image, self, #selector(image(_:didFinishSavingWithError:contextInfo:)), nil)
    }

    @objc private func image(_ image: UIImage, didFinishSavingWithError error: Error?, contextInfo: UnsafeRawPointer) {
        let alert = UIAlertController(
            title: error == nil ? "二维码已保存" : "保存失败",
            message: error == nil ? "可在微信「扫一扫」右上角相册中选择识别。" : "请在系统设置中允许访问相册。",
            preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "好", style: .default))
        present(alert, animated: true)
    }
}