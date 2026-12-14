# NOTICE — 本目录来源与修改

- **上游**：[lostfnm/hotd0g](https://github.com/lostfnm/hotd0g)，作者 Simon Münch (lostfnm)。
- **本目录取自**：作者自己的 [LinkPass888/AirBeep](https://github.com/LinkPass888/AirBeep) 项目里的 `airbeep/Exploit/Hotd0gShim.{h,m}`。那份是 hotd0g 的改写版，专门做成"按路径读写单个文件"的接口，比上游 PoC 更适合本项目的用途。
- **许可证**：`GPL-3.0-or-later`，全文见 [`../../THIRD_PARTY_LICENSES/hotd0g-GPL-3.0.txt`](../../THIRD_PARTY_LICENSES/hotd0g-GPL-3.0.txt)。版权声明与 GPL 头完整保留。

## 在本项目中的修改

1. `hd_fid_grant`：对 `/private/var/mobile/Library` 下的路径，用 **Library 根目录的 inode** 做一次 LocalStorage `fid=` 授权，覆盖整棵子树。这是 WCLab 的做法，AirBeep 原版是直接 lstat 叶子路径。
2. `hd_traverse_grant`：新增对 `/private/var/mobile/Containers` 与 `/private/var/mobile/Media` 的授权，走 `com.apple.mobileslideshow.PhotosFileProvider` 的相对穿越（`../../../../` + 相对路径），同样来自 WCLab。授权后必须真能 `open()` 目标才算成功。
3. 连接层：去掉被 `com.apple.developer.siri` 门控的 `getVoiceShortcutsWithCompletion:` 控制调用（sideload 签名必被 4097 拒），改为直接发真实请求，并在六种连接组合之间轮换。

## 在本项目中的作用

CarCanvas 的全部文件访问都走 hotd0g：

- 读取 `/private/var/mobile/Library/Preferences/com.apple.carplay.plist`（CarPlay 车机配对记录）。
- 对 CarPlay 壁纸容器（`/var/mobile/Containers/Data/Application/<UUID>`）授权后，枚举、读取、写入、备份 `Library/Caches/MappedImageCache/com.apple.CarPlayApp.wallpaper-images` 下的 `.cpbitmap` 文件。

## 边界

- 只对白名单内的路径授权：CarPlay 容器根、Library 下的固定偏好文件。不接受任何用户输入的路径。
- 不写任何偏好文件。
