# BundledIdentity（MFi 配件身份）

这个目录用来放**不随仓库分发**的 MFi 配件身份文件：

```
certificate.p7b
leaf.cer
private.x963
```

App 启动时会从这里读取，用来完成 CarPlay 的配件认证（真正的 AccTransport / iAP2 握手）。
没有这三份文件时，App 仍能编译、安装、打开界面，但连真车 CarPlay 时会认证失败。

## 来源

这三份文件就是本项目二开所用的上游身份材料，已存在于原版
`Crelay-1.6.6-build418-unsigned.ipa` 的 App 根目录里，可直接从包里取出：

```sh
unzip -p Crelay-1.6.6-build418-unsigned.ipa 'Payload/*.app/certificate.p7b' > App/BundledIdentity/certificate.p7b
unzip -p Crelay-1.6.6-build418-unsigned.ipa 'Payload/*.app/leaf.cer'        > App/BundledIdentity/leaf.cer
unzip -p Crelay-1.6.6-build418-unsigned.ipa 'Payload/*.app/private.x963'      > App/BundledIdentity/private.x963
```

## 不要提交进 Git

`.gitignore` 已经排除 `*.p7b`、`*.cer`、`*.x963`。云端构建（GitHub Actions）通过
三个仓库 Secrets 注入，见根目录 `QIANMU.md`。
