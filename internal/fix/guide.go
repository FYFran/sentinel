// Package fix generates human-readable fix guides for security findings.
package fix

import (
	"fmt"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// Template is a fix guide template keyed by vulnerability pattern.
type Template struct {
	WhatItMeans  string // plain language explanation
	Consequence  string // what happens if not fixed
	HowToFix     string // step-by-step
	FixCode      string // copy-paste fix code (for humans)
	Difficulty   string // "简单" | "中等" | "困难"
	TimeEstimate string // "约15分钟"
	AIPrompt     string // paste-ready AI fix prompt snippet
}

// Registry maps finding categories/check IDs to fix templates.
var Registry = map[string]Template{
	// ── 1. RLS not enabled ──
	"rls-missing": {
		WhatItMeans:  "你的数据库任何人都能读写",
		Consequence:  "所有用户数据——个人信息、密码、私信——都能被任何人查看、修改和删除。只要有人拿到你的 Supabase URL 就能直接操作数据库。",
		HowToFix:     "1. 打开 Supabase Dashboard\n2. 左侧菜单 → Authentication → Policies\n3. 逐个点每个表 → 点「Enable RLS」按钮\n4. 为每个表创建至少一条 policy：比如「用户可以读自己的数据」",
		FixCode:      "-- 在 Supabase SQL Editor 里执行\nALTER TABLE users ENABLE ROW LEVEL SECURITY;\n\nCREATE POLICY \"Users can read own data\" ON users\n  FOR SELECT USING (auth.uid() = id);\n\nCREATE POLICY \"Users can update own data\" ON users\n  FOR UPDATE USING (auth.uid() = id);",
		Difficulty:   "简单",
		TimeEstimate: "约15分钟",
	},

	// ── 2. CORS wildcard ──
	"cors-misconfig": {
		WhatItMeans:  "你的 API 允许任何网站随意访问",
		Consequence:  "恶意网站可以在后台用你用户的身份调用你的 API——读数据、发请求、改设置。CSRF 攻击就是利用了这个漏洞。",
		HowToFix:     "1. 找到后端 cors() 配置的地方\n2. 把 origin 从 '*' 改成你前端的真实地址\n3. 如果确实需要多个 origin，用数组列出白名单",
		FixCode:      "// 改之前\napp.use(cors({origin: '*'}));\n\n// 改之后\napp.use(cors({\n  origin: 'https://你的域名.com',\n  credentials: true\n}));\n\n// 多个域名的情况\nconst allowedOrigins = ['https://app.example.com', 'https://admin.example.com'];\napp.use(cors({\n  origin: (origin, callback) => {\n    if (allowedOrigins.includes(origin) || !origin) {\n      callback(null, true);\n    } else {\n      callback(new Error('Not allowed by CORS'));\n    }\n  }\n}));",
		Difficulty:   "简单",
		TimeEstimate: "约5分钟",
	},

	// ── 3. JWT decode without verify ──
	"jwt-misconfig": {
		WhatItMeans:  "你的 JWT 令牌没有验证签名——任何人都能伪造",
		Consequence:  "攻击者可以随意编造 JWT，冒充任意用户登录你的系统。decode() 只是解码 base64，不做任何安全验证。等于你家门不锁——知道地址的人随便进。",
		HowToFix:     "1. 找到所有 jwt.decode() 的地方\n2. 换成 jwt.verify(token, secret)\n3. 确保 secret 是强随机字符串，存在环境变量里",
		FixCode:      "const jwt = require('jsonwebtoken');\n\n// 改之前（不安全）\nconst user = jwt.decode(token); // 只解码，不验证！\n\n// 改之后（安全）\nconst secret = process.env.JWT_SECRET;\nconst user = jwt.verify(token, secret); // 验证签名\n\n// 生成强随机 secret\n// node -e \"console.log(require('crypto').randomBytes(64).toString('hex'))\"",
		Difficulty:   "简单",
		TimeEstimate: "约10分钟",
	},

	// ── 4. Debug routes ──
	"debug-exposure": {
		WhatItMeans:  "你的调试/开发路由上线到了生产环境",
		Consequence:  "任何人访问 /debug 或 /dev 路径可以看到服务器内部状态、环境变量、甚至执行代码。这就是为什么很多网站被黑——调试接口没关。",
		HowToFix:     "1. 搜索代码中所有 /debug、/dev 路由\n2. 加 NODE_ENV 检查，只在开发环境启用\n3. 或者直接删除上线不需要的调试代码",
		FixCode:      "// 改之前\napp.use('/debug', debugRouter);\n\n// 改之后\nif (process.env.NODE_ENV === 'development') {\n  app.use('/debug', debugRouter);\n}\n\n// 更好的做法：完全删除，需要时本地再加",
		Difficulty:   "简单",
		TimeEstimate: "约5分钟",
	},

	// ── 5. SQL injection ──
	"sql-injection": {
		WhatItMeans:  "你的数据库查询用字符串拼接，SQL 注入风险",
		Consequence:  "攻击者可以在输入框里写入 SQL 语句，删除整张表、导出所有用户数据、甚至获取服务器权限。这是最常见也最致命的漏洞。",
		HowToFix:     "1. 绝对不要用字符串拼接构建 SQL\n2. 用参数化查询（prepared statements）\n3. 或者用 ORM 的安全 API（Prisma、Drizzle、Knex）",
		FixCode:      "// 改之前（危险）\nconst query = `SELECT * FROM users WHERE email = '${email}'`;\nconst user = await db.query(query);\n\n// 改之后（安全）参数化查询\nconst user = await db.query(\n  'SELECT * FROM users WHERE email = $1',\n  [email]\n);\n\n// 用 Prisma（自动安全）\nconst user = await prisma.user.findUnique({\n  where: { email: email }\n});",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	// ── 6. Hardcoded secrets ──
	"hardcoded-secret": {
		WhatItMeans:  "你的密钥写在代码里——所有人都能看到",
		Consequence:  "任何人打开浏览器开发者工具就能看到你的 Stripe 密钥、API key、数据库密码。攻击者会扫描 GitHub 找这些密钥，自动化盗刷你的账户。",
		HowToFix:     "1. 马上在服务商后台撤销（revoke）泄露的密钥\n2. 把密钥移到 .env 文件\n3. 确认 .env 在 .gitignore 里\n4. 服务端密钥绝不出现在前端代码中",
		FixCode:      "// .env 文件\nSTRIPE_SECRET_KEY=sk_live_xxxxxxxxxxxx\nDATABASE_URL=postgresql://...\n\n// 代码中引用\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY);\n\n// 前端只需要 publishable key\n// NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_... ← 这个可以放前端\n// STRIPE_SECRET_KEY=sk_live_... ← 这个绝对不能！",
		Difficulty:   "简单",
		TimeEstimate: "约15分钟",
	},

	// ── 7. Error detail exposure ──
	"information-exposure": {
		WhatItMeans:  "你的错误信息暴露了内部实现细节",
		Consequence:  "攻击者可以通过错误信息了解你的数据库结构、使用的框架版本、文件路径。这些信息是后续攻击的「侦查情报」。",
		HowToFix:     "1. 生产环境返回通用错误信息\n2. 详细错误只记录到服务器日志\n3. 不要在错误响应里包含 stack trace",
		FixCode:      "// 改之前\napp.use((err, req, res, next) => {\n  res.status(500).json({\n    error: err.message,\n    stack: err.stack  // 泄露内部信息！\n  });\n});\n\n// 改之后\napp.use((err, req, res, next) => {\n  console.error('[ERROR]', err); // 记录到服务器日志\n  res.status(500).json({\n    error: 'Internal server error' // 通用信息\n  });\n});",
		Difficulty:   "简单",
		TimeEstimate: "约10分钟",
	},

	// ── 8. Eval injection ──
	"code-injection": {
		WhatItMeans:  "你的代码用了 eval() 或 new Function()——代码注入风险",
		Consequence:  "如果 eval 的输入来自用户，攻击者可以在你的服务器上执行任意 JavaScript 代码——读文件、发请求、甚至控制整个服务器。",
		HowToFix:     "1. 问自己：我真的需要 eval 吗？99% 的情况不需要\n2. 解析 JSON → 用 JSON.parse()\n3. 动态调用 → 用对象属性访问 obj[key]()\n4. 模板引擎 → 用安全的模板库（Handlebars、EJS）",
		FixCode:      "// 改之前（危险）\nconst result = eval(userInput);\nconst fn = new Function('x', 'return ' + userInput);\n\n// 改之后（安全）\n// JSON 解析\nconst data = JSON.parse(userInput);\n\n// 动态方法调用\nconst actions = { greet: () => 'hello', bye: () => 'goodbye' };\nif (action in actions) {\n  actions[action]();\n}\n\n// 数学表达式 → 用 math.js 的沙箱模式\n// npm install mathjs\nconst math = require('mathjs');\nconst result = math.evaluate(userInput); // 默认沙箱安全",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	// ── 9. Plaintext password ──
	"weak-crypto": {
		WhatItMeans:  "你的密码没有加密哈希——明文存储",
		Consequence:  "数据库一旦泄露，所有用户的明文密码直接暴露。用户通常多个网站用同一个密码——泄露一个等于泄露全部。",
		HowToFix:     "1. 安装 bcrypt：npm install bcrypt\n2. 注册时 hash 密码再存\n3. 登录时用 bcrypt.compare 验证\n4. 绝对不要用 MD5/SHA1 哈希密码",
		FixCode:      "const bcrypt = require('bcrypt');\n\n// 注册时\nconst hashedPassword = await bcrypt.hash(password, 10);\nawait db.users.insert({ email, password: hashedPassword });\n\n// 登录时\nconst user = await db.users.findByEmail(email);\nconst valid = await bcrypt.compare(password, user.password);\nif (!valid) {\n  throw new Error('密码错误');\n}",
		Difficulty:   "简单",
		TimeEstimate: "约15分钟",
	},

	// ── 10. Missing auth ──
	"missing-auth": {
		WhatItMeans:  "你的 API 接口没有身份验证——任何人知道 URL 就能调用",
		Consequence:  "未授权的用户可以访问、修改、删除任何人的数据。知道用户 ID 就能看别人的订单、私信、个人信息。",
		HowToFix:     "1. 给所有非公开 API 路由加身份验证中间件\n2. Express: 写一个 auth middleware，在路由前调用\n3. Next.js: 在每个 route handler 开头验证 session\n4. 在 API 内部检查「这个用户有没有权限操作这个资源」",
		FixCode:      "// Express 中间件\nconst auth = (req, res, next) => {\n  const token = req.headers.authorization?.split(' ')[1];\n  if (!token) return res.status(401).json({error: '请先登录'});\n  try {\n    req.user = jwt.verify(token, process.env.JWT_SECRET);\n    next();\n  } catch {\n    res.status(401).json({error: '登录已过期'});\n  }\n};\napp.use('/api', auth); // 所有 /api 路由都需要登录\n\n// Next.js App Router\nexport async function GET(req) {\n  const session = await getServerSession(authOptions);\n  if (!session) {\n    return NextResponse.json({error: '请先登录'}, {status: 401});\n  }\n  // ... 业务逻辑\n}",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	// ── Default fallback ──
	"secret-detected": {
		WhatItMeans:  "代码中发现疑似密钥/密码",
		Consequence:  "提交到 Git 的密钥会被自动化扫描工具发现。即使你后来删了，Git 历史里永远保留。",
		HowToFix:     "1. 确认这是真的密钥还是测试数据\n2. 如果是真的——立刻在服务商后台撤销\n3. 移到 .env 文件，确认 .gitignore 包含 .env\n4. 如果是测试数据——加个注释说明",
		FixCode:      "# .gitignore 文件确保包含\n.env\n.env.local\n.env.production\n*.pem\n*.key\ncredentials.json",
		Difficulty:   "简单",
		TimeEstimate: "约5分钟",
	},

	"security": {
		WhatItMeans:  "发现潜在安全问题，需要人工确认",
		Consequence:  "如果不确认，可能存在未修复的安全漏洞。",
		HowToFix:     "检查代码上下文，确认是否真的存在安全风险。如果确认是误报，可以忽略。",
		FixCode:      "# 请人工审查这段代码\n# 如果确定安全，可以忽略此告警",
		Difficulty:   "不确定",
		TimeEstimate: "视情况而定",
	},

	// ── Go-specific templates ──

	"go-hardcoded-secret": {
		WhatItMeans:  "代码中硬编码了密钥/密码/Token",
		Consequence:  "提交到 Git 的密钥会被自动化扫描工具发现。攻击者扫描 GitHub 找到密钥后可直接访问你的服务。",
		HowToFix:     "1. 马上在服务商后台撤销泄露的密钥\n2. 移到环境变量 os.Getenv()\n3. 用 .env 文件 + godotenv 库加载",
		FixCode:      "// 改之前（危险）\nconst apiKey = \"sk-abc123...\"\n\n// 改之后（安全）\nimport \"os\"\napiKey := os.Getenv(\"API_KEY\")\nif apiKey == \"\" {\n    log.Fatal(\"API_KEY not set\")\n}",
		Difficulty:   "简单",
		TimeEstimate: "约10分钟",
	},

	"go-command-injection": {
		WhatItMeans:  "使用 os/exec 执行了用户可控的命令——命令注入风险",
		Consequence:  "攻击者可通过输入注入额外的系统命令。exec.Command 配合用户输入且未验证时可被利用。",
		HowToFix:     "1. 用 exec.Command 的 args 形式（不通过 shell）\n2. 验证和过滤用户输入\n3. 尽量避免调用外部命令",
		FixCode:      "// 改之前（危险）\ncmd := exec.Command(\"sh\", \"-c\", \"ping -c 3 \"+userHost)\n\n// 改之后（安全）\nif !validHost(userHost) {\n    return errors.New(\"invalid host\")\n}\ncmd := exec.Command(\"ping\", \"-c\", \"3\", userHost)",
		Difficulty:   "中等",
		TimeEstimate: "约15分钟",
	},

	"go-weak-crypto": {
		WhatItMeans:  "使用了弱加密算法（MD5/SHA1/DES）",
		Consequence:  "MD5 和 SHA1 已可被碰撞攻击破解。DES 密钥太短可暴力破解。",
		HowToFix:     "1. MD5/SHA1 → crypto/sha256\n2. DES/RC4 → crypto/aes\n3. 用 crypto/rand 替代 math/rand",
		FixCode:      "// 改之前（不安全）\nimport \"crypto/md5\"\nh := md5.Sum(data)\n\n// 改之后（安全）\nimport \"crypto/sha256\"\nh := sha256.Sum256(data)",
		Difficulty:   "简单",
		TimeEstimate: "约10分钟",
	},

	"go-path-traversal": {
		WhatItMeans:  "文件路径由用户输入拼接——路径穿越风险",
		Consequence:  "攻击者可通过 ../ 读取任意文件。os.ReadFile 配合用户输入无验证时直接暴露文件系统。",
		HowToFix:     "1. 用 filepath.Clean() 净化路径\n2. 验证结果路径在允许的目录内\n3. 用白名单限制可访问的文件名",
		FixCode:      "// 改之前（危险）\ndata, _ := os.ReadFile(\"/var/data/\" + userFile)\n\n// 改之后（安全）\nbaseDir := \"/var/data\"\ncleanPath := filepath.Clean(filepath.Join(baseDir, userFile))\nif !strings.HasPrefix(cleanPath, baseDir) {\n    return nil, errors.New(\"path traversal\")\n}\ndata, err := os.ReadFile(cleanPath)",
		Difficulty:   "中等",
		TimeEstimate: "约15分钟",
	},

	// ── Python-specific templates ──

	"insecure-deserialization": {
		WhatItMeans:  "你的代码用了不安全的反序列化函数",
		Consequence:  "攻击者可以构造恶意数据，在你的服务器上执行任意代码。pickle.loads() 和 yaml.load() 不验证输入内容——反序列化数据时，嵌入的恶意代码会被自动执行。这是最危险的 Python 漏洞之一。",
		HowToFix:     "1. 永远不要用 pickle.loads() 处理不可信的数据\n2. 如果必须反序列化，用 json.loads() 替代（JSON 是安全的）\n3. 如果用 YAML，用 yaml.safe_load() 替代 yaml.load()\n4. 如果必须用 pickle，用 hmac 签名验证数据来源",
		FixCode:      "# 改之前（危险）\ndata = pickle.loads(user_input)\nconfig = yaml.load(file_content)\n\n# 改之后（安全）\nimport json\ndata = json.loads(user_input)\n\nimport yaml\nconfig = yaml.safe_load(file_content)\n\n# 如果必须用 pickle — 加 HMAC 签名\nimport hmac, hashlib, pickle\ndef safe_load(signed_data, secret):\n    data, sig = signed_data\n    expected = hmac.new(secret, data, hashlib.sha256).digest()\n    if not hmac.compare_digest(sig, expected):\n        raise ValueError('数据被篡改')\n    return pickle.loads(data)",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	"command-injection": {
		WhatItMeans:  "你的代码直接把用户输入传给系统命令",
		Consequence:  "攻击者可以通过输入注入额外的系统命令。比如输入 'file.txt; rm -rf /' 会先列出文件再删除整个系统。os.system() 和 subprocess(shell=True) 都会触发 shell 解析。",
		HowToFix:     "1. 尽量避免调用系统命令，用 Python 标准库替代\n2. 如果必须调命令，用 subprocess.run() 并传 list 参数（不要用 shell=True）\n3. 用 shlex.quote() 转义用户输入\n4. 绝对不要把用户输入拼接到命令字符串里",
		FixCode:      "# 改之前（危险）\nos.system(f'ls {user_path}')\nsubprocess.run(f'rm -rf {user_dir}', shell=True)\n\n# 改之后（安全）\nimport subprocess, shlex\nsubprocess.run(['ls', user_path])  # 传 list，不用 shell\nsubprocess.run(['rm', '-rf', user_dir])  # 不调 shell\n\n# 如果必须用 shell 参数\nsubprocess.run(f'ls {shlex.quote(user_path)}', shell=True)\n\n# 更好的做法：用 Python 标准库\nimport os, shutil\nfiles = os.listdir(user_path)  # 代替 ls\nshutil.rmtree(user_dir)        # 代替 rm -rf",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	"ssl-verification": {
		WhatItMeans:  "你的 HTTPS 请求关闭了 SSL 证书验证",
		Consequence:  "中间人攻击者可以伪造服务器证书，拦截和篡改你的所有 HTTPS 通信。verify=False 等于说「我不在乎连接的另一端是谁」——这在生产环境中非常危险。",
		HowToFix:     "1. 删掉 verify=False\n2. 如果遇到证书错误，先确认服务器证书是否有效\n3. 如果是自签名证书，把 CA 证书加到信任链\n4. 不要因为「测试时懒得配证书」就在代码里关验证",
		FixCode:      "# 改之前（危险）\nresponse = requests.get('https://api.example.com', verify=False)\nresponse = requests.post(url, data=payload, verify=False)\n\n# 改之后（安全）\nresponse = requests.get('https://api.example.com')  # 默认验证\nresponse = requests.post(url, data=payload)  # verify=True 是默认\n\n# 需要自定义 CA 证书时\nresponse = requests.get(url, verify='/path/to/ca-bundle.crt')",
		Difficulty:   "简单",
		TimeEstimate: "约5分钟",
	},

	// ── Python-specific templates ──

	"python-weak-crypto": {
		WhatItMeans:  "使用了弱哈希算法（MD5/SHA1）或弱随机数",
		Consequence:  "MD5 和 SHA1 已可被碰撞攻击破解。用于密码哈希时攻击者可暴力破解。random 模块随机数可预测，不适合安全用途。",
		HowToFix:     "1. 密码哈希用 hashlib.sha256() 或 bcrypt\n2. 安全随机数用 secrets 模块替代 random\n3. 非安全用途加注释",
		FixCode:      "# 改之前（不安全）\nimport hashlib, random\nh = hashlib.md5(password.encode()).hexdigest()\ntoken = random.randint(0, 999999)\n\n# 改之后（安全）\nimport hashlib, secrets\nh = hashlib.sha256(password.encode()).hexdigest()\ntoken = secrets.token_hex(16)",
		Difficulty:   "简单",
		TimeEstimate: "约15分钟",
	},

	"python-code-injection": {
		WhatItMeans:  "使用了 eval/exec 处理不可信输入——代码注入风险",
		Consequence:  "用户输入进入 eval() 后，攻击者可在服务器上执行任意 Python 代码：读取文件、访问数据库、删除数据。",
		HowToFix:     "1. JSON 解析用 json.loads()\n2. 动态调用用 getattr() 或字典映射\n3. 数学表达式用 ast.literal_eval()",
		FixCode:      "# 改之前（危险）\nresult = eval(user_input)\n\n# 改之后（安全）\nimport json, ast\nresult = json.loads(user_input)\nresult = ast.literal_eval(user_input)\n\n# 动态方法调用\nmethods = {'add': add_func}\nif action in methods: methods[action]()",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	"python-sql-injection": {
		WhatItMeans:  "SQL 查询用了字符串拼接——SQL 注入风险",
		Consequence:  "攻击者可在输入中写入 SQL 语句，读取、修改或删除数据库中任意数据。Web 应用中最常见也最危险的漏洞。",
		HowToFix:     "1. 用参数化查询 cursor.execute(sql, (param,))\n2. ORM 用 Django/SQLAlchemy 安全 API\n3. 绝对不用 f-string 或 + 拼接用户输入到 SQL",
		FixCode:      "# 改之前（危险）\nquery = f\"SELECT * FROM users WHERE email = '{email}'\"\ncursor.execute(query)\n\n# 改之后（安全）\ncursor.execute(\"SELECT * FROM users WHERE email = ?\", (email,))",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	// ── Java-specific templates ──

	"java-weak-crypto": {
		WhatItMeans:  "使用了弱加密算法（MD5/SHA1）处理安全数据",
		Consequence:  "MD5 和 SHA1 已可被碰撞攻击破解。如果用于密码哈希或数字签名，攻击者可以伪造数据或破解密码。",
		HowToFix:     "1. 将 MessageDigest.getInstance(\"MD5\") 改为 \"SHA-256\" 或 \"SHA-512\"\n2. 密码哈希用 BCrypt：import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder\n3. 非安全用途（如 checksum）加注释说明",
		FixCode:      "// 改之前（MD5 不安全）\nMessageDigest md = MessageDigest.getInstance(\"MD5\");\n\n// 改之后（SHA-256）\nMessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n\n// 密码哈希用 BCrypt\nimport org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\nBCryptPasswordEncoder encoder = new BCryptPasswordEncoder();\nString hashed = encoder.encode(password);\nboolean match = encoder.matches(rawPassword, hashed);",
		Difficulty:   "简单",
		TimeEstimate: "约15分钟",
	},

	"java-sql-injection": {
		WhatItMeans:  "SQL 语句使用了字符串拼接——存在 SQL 注入风险",
		Consequence:  "攻击者可以通过输入恶意 SQL 代码读取、修改或删除数据库中的任意数据。SQL 注入是 OWASP Top 10 中最常见的严重漏洞。",
		HowToFix:     "1. 绝对不要用 + 或 String.format 拼接 SQL\n2. 用 PreparedStatement 替代 Statement\n3. ORM 项目用 JPA Criteria API 或 named parameters",
		FixCode:      "// 改之前（危险：字符串拼接）\nString query = \"SELECT * FROM users WHERE email = '\" + email + \"'\";\nStatement stmt = conn.createStatement();\nResultSet rs = stmt.executeQuery(query);\n\n// 改之后（PreparedStatement）\nString query = \"SELECT * FROM users WHERE email = ?\";\nPreparedStatement pstmt = conn.prepareStatement(query);\npstmt.setString(1, email);\nResultSet rs = pstmt.executeQuery();",
		Difficulty:   "中等",
		TimeEstimate: "约30分钟",
	},

	"java-xxe": {
		WhatItMeans:  "你的代码没有防御 XXE（XML 外部实体）攻击",
		Consequence:  "攻击者可以构造恶意 XML 读取服务器上的任意文件、发起 SSRF 请求、甚至导致拒绝服务（Billion Laughs 攻击）。这是 OWASP Top 10 的经典漏洞。",
		HowToFix:     "1. 用 JDK 内置的安全工厂创建 XML 解析器\n2. 禁用 DOCTYPE 和外部实体\n3. 或者用更安全的替代：JSON 替代 XML\n4. Spring Boot 项目可以在配置中全局禁用 XXE",
		FixCode:      "// 改之前（危险）\nDocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\nDocumentBuilder builder = factory.newDocumentBuilder();\nDocument doc = builder.parse(inputStream);\n\n// 改之后（安全）\nDocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\nfactory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\nfactory.setFeature(\"http://xml.org/sax/features/external-general-entities\", false);\nfactory.setFeature(\"http://xml.org/sax/features/external-parameter-entities\", false);\nfactory.setXIncludeAware(false);\nfactory.setExpandEntityReferences(false);\nDocumentBuilder builder = factory.newDocumentBuilder();",
		Difficulty:   "中等",
		TimeEstimate: "约20分钟",
	},

	"java-command-injection": {
		WhatItMeans:  "代码直接执行用户输入的系统命令——命令注入风险",
		Consequence:  "攻击者可以注入额外的系统命令。比如输入 'example.com; rm -rf /' 会先 ping 再删除文件。Runtime.exec() 会触发 shell 解析。",
		HowToFix:     "1. 尽量避免调用系统命令，用 Java 标准库替代\n2. 如果必须调命令，用 ProcessBuilder 并传 List 参数（不调 shell）\n3. 验证和过滤用户输入——用白名单限定允许的字符",
		FixCode:      "// 改之前（危险）\nRuntime.getRuntime().exec(\"ping -c 3 \" + host);\n\n// 改之后（ProcessBuilder + 白名单验证）\nif (!host.matches(\"[a-zA-Z0-9.-]+\")) {\n    throw new IllegalArgumentException(\"Invalid host\");\n}\nProcessBuilder pb = new ProcessBuilder(\"ping\", \"-c\", \"3\", host);\nProcess p = pb.start();",
		Difficulty:   "中等",
		TimeEstimate: "约20分钟",
	},

	"java-hardcoded-secret": {
		WhatItMeans:  "代码中硬编码了密钥/密码——所有人可见",
		Consequence:  "提交到 Git 的密钥会被自动化扫描工具发现。即使后来删除，Git 历史中永久保留。攻击者扫描 GitHub 找到密钥后会自动化盗刷。",
		HowToFix:     "1. 马上在服务商后台撤销（revoke）泄露的密钥\n2. 把密钥移到环境变量或配置文件\n3. 确认配置文件在 .gitignore 中\n4. 生产环境用密钥管理服务（AWS Secrets Manager / HashiCorp Vault）",
		FixCode:      "# application.properties\naws.secret.key=${AWS_SECRET_KEY}\ndb.password=${DB_PASSWORD}\n\n// Java 代码中\n@Value(\"${aws.secret.key}\")\nprivate String awsSecretKey;\n\n// 或者从环境变量读取\nString dbPassword = System.getenv(\"DB_PASSWORD\");",
		Difficulty:   "简单",
		TimeEstimate: "约15分钟",
	},

	"java-path-traversal": {
		WhatItMeans:  "文件路径由用户输入拼接而成——路径穿越风险",
		Consequence:  "攻击者可以通过 ../ 跳转到任意目录，读取 /etc/passwd、应用配置文件、甚至覆盖关键系统文件。",
		HowToFix:     "1. 用 Path.resolve() 并验证结果在允许的目录内\n2. 用 Path.normalize() 规范化路径\n3. 绝对不要直接拼接用户输入到文件路径\n4. 用白名单限制可访问的文件名",
		FixCode:      "// 改之前（危险）\nFile file = new File(\"/var/www/uploads/\" + filename);\nFileInputStream fis = new FileInputStream(file);\n\n// 改之后（安全）\nPath baseDir = Paths.get(\"/var/www/uploads\").toRealPath();\nPath filePath = baseDir.resolve(filename).normalize();\nif (!filePath.startsWith(baseDir)) {\n    throw new SecurityException(\"Path traversal detected\");\n}\nbyte[] data = Files.readAllBytes(filePath);",
		Difficulty:   "中等",
		TimeEstimate: "约20分钟",
	},

	"xxe": {
		WhatItMeans:  "XML 解析器没有防御 XXE（XML 外部实体）攻击",
		Consequence:  "攻击者可以构造恶意 XML 读取服务器上的任意文件、发起 SSRF 请求、甚至导致拒绝服务（Billion Laughs 攻击）。这是 OWASP Top 10 的经典漏洞。",
		HowToFix:     "1. 禁用 DOCTYPE 和外部实体\n2. 用安全的解析器配置\n3. 或者用 JSON 替代 XML",
		FixCode:      "# Python\nimport defusedxml.ElementTree as ET\ntree = ET.parse(xml_file)\n\n// Java\nDocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\nfactory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);",
		Difficulty:   "中等",
		TimeEstimate: "约20分钟",
	},

	"path-traversal": {
		WhatItMeans:  "文件路径由用户输入拼接而成——路径穿越风险",
		Consequence:  "攻击者可以通过 ../ 跳转到任意目录，读取 /etc/passwd、应用配置文件、甚至覆盖关键系统文件。",
		HowToFix:     "1. 用 java.nio.file.Path.resolve() 并验证结果在允许的目录内\n2. 用 Path.normalize() 规范化路径\n3. 绝对不要直接拼接用户输入到文件路径\n4. 用白名单限制可访问的文件名",
		FixCode:      "// 改之前（危险）\nFile file = new File(\"/uploads/\" + userFileName);\nFileInputStream fis = new FileInputStream(file);\n\n// 改之后（安全）\nPath baseDir = Paths.get(\"/uploads\").toRealPath();\nPath filePath = baseDir.resolve(userFileName).normalize();\nif (!filePath.startsWith(baseDir)) {\n    throw new SecurityException(\"路径穿越攻击检测\");\n}\nFileInputStream fis = new FileInputStream(filePath.toFile());",
		Difficulty:   "中等",
		TimeEstimate: "约20分钟",
	},
}

// Language-tool mapping for fix guide prefix lookup.
var javaTools = map[string]bool{"spotbugs": true, "semgrep-java": true}
var pythonTools = map[string]bool{"bandit": true, "semgrep-python": true, "semgrep-python-vibe": true}
var jsTools = map[string]bool{"semgrep-js": true, "semgrep-vibe": true}
var goTools = map[string]bool{"gosec": true}

// Generate creates a FixGuide for a given finding.
func Generate(f *report.Finding) *report.FixGuide {
	// Language-aware lookup: try "<lang>-<category>" first for language-specific tools
	prefix := ""
	switch {
	case javaTools[f.Tool]:
		prefix = "java-"
	case pythonTools[f.Tool]:
		prefix = "python-"
	case jsTools[f.Tool]:
		prefix = "js-"
	case goTools[f.Tool]:
		prefix = "go-"
	}

	// Try exact category match first (with optional java- prefix)
	tmpl, ok := Registry[prefix+f.Category]
	if !ok {
		tmpl, ok = Registry[f.Category]
	}
	if !ok {
		// Try partial match
		for key, t := range Registry {
			if strings.Contains(f.Category, key) || strings.Contains(key, f.Category) {
				tmpl = t
				ok = true
				break
			}
		}
	}
	if !ok {
		// Try matching against check ID / title
		for key, t := range Registry {
			if strings.Contains(strings.ToLower(f.Title), key) ||
				strings.Contains(strings.ToLower(f.Message), key) {
				tmpl = t
				ok = true
				break
			}
		}
	}
	if !ok {
		tmpl = Registry["security"]
	}

	guide := &report.FixGuide{
		WhatItMeans:  tmpl.WhatItMeans,
		Consequence:  tmpl.Consequence,
		HowToFix:     tmpl.HowToFix,
		FixCode:      tmpl.FixCode,
		Difficulty:   tmpl.Difficulty,
		TimeEstimate: tmpl.TimeEstimate,
		AIPrompt:     tmpl.AIPrompt,
	}

	// Customize with file/line context
	if f.FilePath != "" && f.LineNumber > 0 {
		ctx := fmt.Sprintf("// %s:%d", f.FilePath, f.LineNumber)
		guide.FixCode = ctx + "\n" + guide.FixCode
		if guide.AIPrompt == "" {
			// Auto-populate from prompt templates
			if instr, ok := promptTemplates[f.Category]; ok {
				guide.AIPrompt = fmt.Sprintf("文件 %s 第 %d 行：%s", f.FilePath, f.LineNumber, instr)
			} else {
				// Try partial match
				found := false
				for key, instr := range promptTemplates {
					if strings.Contains(f.Category, key) || strings.Contains(key, f.Category) {
						guide.AIPrompt = fmt.Sprintf("文件 %s 第 %d 行：%s", f.FilePath, f.LineNumber, instr)
						found = true
						break
					}
				}
				if !found {
					guide.AIPrompt = fmt.Sprintf("文件 %s 第 %d 行：请根据修复指引修复此安全问题。", f.FilePath, f.LineNumber)
				}
			}
		}
	}

	return guide
}

// Lookup returns a fix guide for a given category string without needing a full Finding.
// Used by the MCP server to explain findings from cache.
func Lookup(category string) *report.FixGuide {
	tmpl, ok := Registry[category]
	if !ok {
		for key, t := range Registry {
			if strings.Contains(category, key) || strings.Contains(key, category) {
				tmpl = t
				ok = true
				break
			}
		}
	}
	if !ok {
		tmpl = Registry["security"]
	}
	return &report.FixGuide{
		WhatItMeans:  tmpl.WhatItMeans,
		Consequence:  tmpl.Consequence,
		HowToFix:     tmpl.HowToFix,
		FixCode:      tmpl.FixCode,
		Difficulty:   tmpl.Difficulty,
		TimeEstimate: tmpl.TimeEstimate,
		AIPrompt:     tmpl.AIPrompt,
	}
}

// ApplyAll generates and attaches fix guides to all findings.
func ApplyAll(findings []report.Finding) []report.Finding {
	for i := range findings {
		findings[i].FixGuide = Generate(&findings[i])
	}
	return findings
}
