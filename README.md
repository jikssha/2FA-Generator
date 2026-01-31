# 🔐 Cloudflare 2FA Generator

**基于 Cloudflare Workers 的双因素验证码生成器**

极简瑞士风格 UI · 深浅主题切换 · 云端同步 · 仅管理员可登录

---

## 🚀 快速部署

### 方式一：Fork 仓库（推荐）

1. Fork 本仓库到你的 GitHub
2. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com)
3. 进入 **Workers & Pages → Create → Pages**
4. 选择 **Connect to Git** → 选择你 Fork 的仓库
5. 部署设置保持默认 → 点击 **Save and Deploy**

---

### 方式二：手动部署

#### 步骤一：创建 Worker

1. 进入 **Workers & Pages → Create Application → Create Worker**
2. 命名为 `totp-generator` → 点击 **Deploy**
3. 点击 **Edit Code**
4. 删除默认代码，粘贴 `worker_1.js` 全部内容
5. 点击 **Save and Deploy**

#### 步骤二：创建数据库

1. 进入 **Storage & Databases → D1 SQL Database**
2. 点击 **Create** → 命名 `2fa-database`
3. 进入数据库 → **Console** → 执行以下 SQL：

```sql
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  vault_password_hash TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS saved_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  account_name TEXT NOT NULL,
  encrypted_secret TEXT NOT NULL,
  issuer TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS totp_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  secret TEXT NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_saved_accounts_user_id ON saved_accounts(user_id);
CREATE INDEX IF NOT EXISTS idx_totp_logs_user_id ON totp_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_totp_logs_timestamp ON totp_logs(timestamp DESC);
```

#### 步骤三：绑定数据库

1. 进入 **Workers & Pages** → 点击 `totp-generator`
2. **Settings → Variables and Secrets**
3. 找到 **D1 Database Bindings** → **Add binding**
4. 填写：

   | 项目 | 值 |
   |------|-----|
   | Variable name | `DB`（必须大写） |
   | D1 database | `2fa-database` |

5. 点击 **Save** → **Save and Deploy**

---

## ✅ 完成！

访问 `https://totp-generator.<你的子域>.workers.dev` 即可使用。

---

## � 默认管理员账号

| 用户名 | 密码 |
|--------|------|
| `admin` | `admin123` |

> ⚠️ **请在部署后立即修改密码！**

### 自定义管理员账号

在 Worker **Settings → Variables** 添加：

| 变量名 | 值 |
|--------|-----|
| `ADMIN_USERNAME` | 自定义用户名 |
| `ADMIN_PASSWORD` | 自定义密码 |

---

## 🎨 功能特性

- **极简瑞士风格** - 纯色背景、清晰层级、高对比度
- **深浅主题切换** - 点击右上角 ☀️/🌙 按钮切换
- **仅管理员登录** - 游客仅可使用生成器，无法查看账号和记录
- **响应式设计** - 适配手机、平板、桌面

---

## 🔧 可选配置

### Telegram 通知

| 变量名 | 值 |
|--------|-----|
| `TELEGRAM_BOT_TOKEN` | 你的 Bot Token |
| `TELEGRAM_CHAT_ID` | 你的 Chat ID |

### 自定义域名

在 Worker 设置中添加 **Custom Domains** 或通过 Routes 绑定已有域名
