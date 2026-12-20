# 个人自动化 IPA 源（LiveContainer / SideStore / AltStore）

零维护方案：**不搬运、不重打包 IPA**，由 GitHub Actions 每 6 小时自动检查上游 GitHub Releases，提取真实的 `Info.plist` / 权限 / 图标并生成 `apps.json`，直接引用上游官方 Release 直链。

## 3 步部署

1. 在 GitHub 新建一个**公开（Public）**仓库（建议公开，这样 Raw 地址无需 Token 就能直接给 SideStore / LiveContainer 读取；私有仓库无法直接被手机端拉取）。
2. 把本目录所有文件上传（或 `git push`）到仓库的 `main` 分支：
   - `.github/workflows/update-source.yml`
   - `scripts/build_source.py`
   - `repos.json`
3. 打开仓库的 **Settings → Actions → General → Workflow permissions**，确认选中 **Read and write permissions**；然后进入 **Actions → Update IPA Source → Run workflow** 手动跑一次生成初始 `apps.json`。

## 添加到手机

复制下面地址（替换成你的用户名和仓库名）：

```text
https://raw.githubusercontent.com/<你的用户名>/<你的仓库名>/main/apps.json
```

在 **SideStore** 或 **LiveContainer** 中：打开 **Sources（源）** → 右上角 **+** → 粘贴上述链接即可。

## 日常怎么加新项目

只需要编辑 `repos.json` 的 `apps` 数组，加一项并保存，GitHub Actions 会自动触发更新：

```json
{
  "repo": "所有者/仓库名",
  "name": "自定义显示名称（可选）",
  "subtitle": "一句话简介（可选）",
  "category": "other",
  "asset_regex": "\\.ipa$",
  "include_prerelease": false
}
```

- **缓存机制**：只有上游发布了新版 Release（`tag_name` 或资产变化）才会临时下载一次 IPA 解析元数据；没更新直接跳过，几秒完成。
- **版本回退**：每个应用默认保留最近 5 个历史版本。
- **跳过测试版**：默认只抓取正式版（`Latest`），避免抓到非安装包的 pre-release 依赖组件（例如 LoveIwara 的 `frame-interp-1`）。

## 关于 `Han1meViewer`

原版 `misaka10032w/Han1meViewer` 是纯 Android（Kotlin）项目，Release 中只有 `.apk`，没有 `.ipa`。当前配置已收录独立的 iOS 移植版 **`pgs666/Han1meViewer-iOS`**（因为作者将目前的版本全部标记为 `prerelease`，所以配置里开启了 `"include_prerelease": true`）。

## 小提示：防止 GitHub 停用定时任务

如果仓库连续 **60 天没有任何提交或活动**，GitHub 会自动暂停 `schedule` 定时任务。偶尔点一次 Actions 页面里的 **Run workflow** 或给 `repos.json` 增删项目即可恢复。
