const express = require('express')
const axios = require('axios')
const cors = require('cors')
const dotenv = require('dotenv')
const crypto = require('crypto')
const { createDAVClient } = require('tsdav');
const qs = require('querystring')

dotenv.config()

const app = express()
app.use(cors())
app.use(express.json())

/**
 * ВРЕМЕННОЕ ХРАНИЛИЩЕ
 * login -> encryptedPassword
 * (в проде заменить на БД)
 */
const storage = new Map()

/**
 * Ключ шифрования (32 байта)
 */
const ENCRYPTION_KEY = crypto
	.createHash('sha256')
	.update(process.env.SECRET_KEY)
	.digest()

/**
 * AES-256-CBC
 */
function encrypt(text) {
	const iv = crypto.randomBytes(16)
	const cipher = crypto.createCipheriv('aes-256-cbc', ENCRYPTION_KEY, iv)

	let encrypted = cipher.update(text, 'utf8', 'hex')
	encrypted += cipher.final('hex')

	return iv.toString('hex') + ':' + encrypted
}

function decrypt(data) {
	const [ivHex, encrypted] = data.split(':')
	const iv = Buffer.from(ivHex, 'hex')

	const decipher = crypto.createDecipheriv('aes-256-cbc', ENCRYPTION_KEY, iv)

	let decrypted = decipher.update(encrypted, 'hex', 'utf8')
	decrypted += decipher.final('utf8')

	return decrypted
}

/**
 * OAuth redirect
 */
app.get('/auth/yandex', (req, res) => {
	const url =
		'https://oauth.yandex.ru/authorize' +
		'?response_type=code' +
		`&client_id=${process.env.YANDEX_CLIENT_ID}` +
		`&redirect_uri=${process.env.YANDEX_REDIRECT_URI}`

	res.redirect(url)
})

/**
 * OAuth callback
 */
app.get('/auth/yandex/callback', async (req, res) => {
	const { code } = req.query

	if (!code) {
		return res.status(400).send('No code provided')
	}

	try {
		// Обмен code на access_token
		const tokenRes = await axios.post(
			'https://oauth.yandex.ru/token',
			qs.stringify({
				grant_type: 'authorization_code',
				code,
				client_id: process.env.YANDEX_CLIENT_ID,
				client_secret: process.env.YANDEX_CLIENT_SECRET,
			}),
			{
				headers: {
					'Content-Type': 'application/x-www-form-urlencoded',
				},
			}
		)

		const { access_token } = tokenRes.data

		// Получаем логин пользователя
		const userInfo = await axios.get('https://login.yandex.ru/info', {
			headers: {
				Authorization: `OAuth ${access_token}`,
			},
		})

		const login = userInfo.data.login

		// Редирект на фронт с login
		res.redirect(`${process.env.FRONTEND_URL}?login=${login}`)
	} catch (err) {
		console.error(err.response?.data || err)
		res.status(500).send('OAuth error')
	}
})

/**
 * Проверка — есть ли app-password
 */
app.get('/api/status/:login', (req, res) => {
	const { login } = req.params
	res.json({ hasPassword: storage.has(login) })
})

/**
 * Сохранение app-password (один раз)
 */
app.post('/api/app-password', (req, res) => {
	const { login, appPassword } = req.body

	const encrypted = encrypt(appPassword)
	storage.set(login, encrypted)

	res.json({ ok: true })
})

/**
 * Получение календарей через CalDAV
 */
app.get('/api/calendars/:login', async (req, res) => {
  const { login } = req.params
  if (!storage.has(login)) return res.status(403).json({ error: 'No password' })

  const password = decrypt(storage.get(login))

  try {
    const client = await createDAVClient({
      serverUrl: 'https://caldav.yandex.ru',
      credentials: { username: login, password },
      authMethod: 'Basic',
      defaultAccountType: 'caldav',
    });

    const cals = await client.fetchCalendars();

    res.json(
      cals.map(c => ({
        name: c.displayName,
        url: c.url,
      }))
    );
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'CalDAV fetch failed' });
  }
});

app.listen(3000, () => {
	console.log('Server running on http://localhost:3000')
})
