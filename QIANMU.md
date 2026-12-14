# QianMu（千慕）· 本田型格 CarPlay 车机

这是把 [CarWithin](https://github.com/xmz28/CarWithin)（AGPL-3.0）二开成「千慕」品牌的自建版本，
只为自己和自己的车用：界面换成深蓝主题、品牌换成千慕 / 粤型社、图标与文案全部重做。

## 和上游的关系

- 内核、协议栈（CarPlay 私有通道、CarLife、九号、极核、凯越、春风、张雪、首驱、尔雅、台铃、
  Eylink、PXC、CarLink、各 BMS）全部来自上游，未删减。
- 改动集中在：`App/QianMuTheme.swift`（新增蓝色主题层）、`App/AppDelegate.swift`（窗口与全局外观）、
  `App/ReceiverViewController.swift`（主页面背景、卡片、颜色）、`App/SupportViews.swift`（公众号页文案）、
  `App/Localization/Localizable.xcstrings`（品牌文案）、`App/Assets.xcassets`（图标与启动屏配色）。
- 许可仍是 **AGPL-3.0**：对外分发（群里发 IPA、公众号放下载）时必须同时提供这份源码。

## 本地构建（macOS + Xcode 26）

```sh
python3 Tools/generate_project.py            # 由 App/*.swift 生成 TDSCarKit.xcodeproj
xcodebuild -project TDSCarKit.xcodeproj -scheme TDSCarKit \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO -derivedDataPath build/source build
mkdir -p Payload && cp -R build/source/Build/Products/Release-iphoneos/TDSCarKit.app Payload/
zip -qry QianMu-unsigned.ipa Payload
```

## 云端构建（GitHub Actions，不需要 Mac）

推送到 `main` 即自动出包：`.github/workflows/build-ipa.yml`，
产物在 Actions → 该次运行 → Artifacts → `QianMu-unsigned-ipa`。

首次需要配 3 个 Secrets（Settings → Secrets and variables → Actions → New repository secret），
值是对应文件的 base64：

| Secret 名 | 文件 |
| --- | --- |
| `MFI_CERT_P7B_B64` | `certificate.p7b` |
| `MFI_LEAF_CER_B64` | `leaf.cer` |
| `MFI_KEY_X963_B64` | `private.x963` |

生成 base64（macOS/Linux）：

```sh
base64 -i certificate.p7b | pbcopy     # 依次三个
```

Windows（PowerShell）：

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes("C:\path\certificate.p7b"))
```

不配也能出包（只是真机 CarPlay 认证会失败）。

## 装配

产物是**未签名 IPA**，需要自签后再装：Sideloadly / TrollStore / AltStore / 自己的企业证书都行。
Bundle ID 固定为 `com.Jan.Crelay`，覆盖安装不会丢车辆记录和 Wi-Fi 预设。

## 品牌改动清单

| 项目 | 值 |
| --- | --- |
| App 名称 | QianMu（千慕） |
| 版本 | 1.7.0（500）起 |
| 主色 | 千慕蓝 `#2E7BFF`，底色深蓝 `#061120` |
| 公众号 | 粤型社 |
| 抖音 | 型格小盆友 |
| 店铺 | 千慕淘 |
