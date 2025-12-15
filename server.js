const express = require('express')
const axios = require('axios')
const cors = require('cors')
const dotenv = require('dotenv')
const crypto = require('crypto')
const { createDAVClient, createCalendarObject } = require('tsdav')
const qs = require('querystring')

dotenv.config()

const app = express()
app.use(cors())
app.use(express.json())

const storage = new Map()
const ENCRYPTION_KEY = crypto.createHash('sha256').update(process.env.SECRET_KEY).digest()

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

// OAuth
app.get('/auth/yandex', (req, res) => {
  const url =
    'https://oauth.yandex.ru/authorize' +
    '?response_type=code' +
    `&client_id=${process.env.YANDEX_CLIENT_ID}` +
    `&redirect_uri=${process.env.YANDEX_REDIRECT_URI}`
  res.redirect(url)
})

app.get('/auth/yandex/callback', async (req, res) => {
  const { code } = req.query
  if (!code) return res.status(400).send('No code provided')

  try {
    const tokenRes = await axios.post(
      'https://oauth.yandex.ru/token',
      qs.stringify({
        grant_type: 'authorization_code',
        code,
        client_id: process.env.YANDEX_CLIENT_ID,
        client_secret: process.env.YANDEX_CLIENT_SECRET,
      }),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    )

    const { access_token } = tokenRes.data
    const userInfo = await axios.get('https://login.yandex.ru/info', {
      headers: { Authorization: `OAuth ${access_token}` },
    })

    const login = userInfo.data.login
    res.redirect(`${process.env.FRONTEND_URL}?login=${login}`)
  } catch {
    res.status(500).send('OAuth error')
  }
})

// App-password
app.get('/api/status/:login', (req, res) => {
  const { login } = req.params
  res.json({ hasPassword: storage.has(login) })
})

app.post('/api/app-password', (req, res) => {
  const { login, appPassword } = req.body
  storage.set(login, encrypt(appPassword))
  res.json({ ok: true })
})

// Fetch calendars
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
    })

    const cals = await client.fetchCalendars()
    const calendars = cals.map(c => ({ name: c.displayName, url: c.url || c.href }))
    res.json(calendars)
  } catch {
    res.status(500).json({ error: 'CalDAV fetch failed' })
  }
})

// Create event
app.post('/api/calendars/:login/events', async (req, res) => {
  const { login } = req.params
  const { calendarUrl, summary, description, start, end, location } = req.body

  if (!storage.has(login)) return res.status(403).json({ error: 'No app-password for this login' })
  if (!calendarUrl || !summary || !start || !end) return res.status(400).json({ error: 'Missing required fields' })

  const password = decrypt(storage.get(login))

  try {
    const client = await createDAVClient({
      serverUrl: 'https://caldav.yandex.ru',
      credentials: { username: login, password },
      authMethod: 'Basic',
      defaultAccountType: 'caldav',
    })

    const cals = await client.fetchCalendars()
    const calendar = cals.find(c => c.url === calendarUrl)
    if (!calendar) return res.status(404).json({ error: 'Calendar not found' })

    const formatDate = dateStr => new Date(dateStr).toISOString().replace(/[-:]/g, '').split('.')[0] + 'Z'

    const iCalString = `
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:${Date.now()}-${login}@yandex
DTSTAMP:${formatDate(new Date())}
DTSTART:${formatDate(start)}
DTEND:${formatDate(end)}
SUMMARY:${summary}
DESCRIPTION:${description || ''}
LOCATION:${location || ''}
END:VEVENT
END:VCALENDAR
    `.trim()

    const fileName = `${Date.now()}-${Math.random().toString(36).substring(2, 10)}.ics`

    await createCalendarObject({
      calendar,
      filename: fileName,
      iCalString,
      headers: { Authorization: 'Basic ' + Buffer.from(`${login}:${password}`).toString('base64') },
    })

    res.json({ ok: true })
  } catch {
    res.status(500).json({ error: 'CalDAV create event failed' })
  }
})

app.listen(3000, () => console.log('Server running on http://localhost:3000'))
