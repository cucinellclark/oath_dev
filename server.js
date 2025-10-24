'use strict'

const express = require('express')
const jwt = require('jsonwebtoken')
const session = require('express-session')
const bcrypt = require('bcryptjs')
const cookieParser = require('cookie-parser')
const path = require('path')

const app = express()
const port = process.env.PORT || 3000

// Middleware
app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())
app.use(express.static(path.join(__dirname, 'public')))

// Session configuration
app.use(session({
  secret: process.env.SESSION_SECRET || 'your-secret-key-change-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: { 
    secure: process.env.NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000 // 24 hours
  }
}))

// In-memory user store (replace with database in production)
const users = [
  {
    id: 1,
    username: 'admin',
    password: '$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', // password
    email: 'admin@example.com'
  },
  {
    id: 2,
    username: 'user',
    password: '$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', // password
    email: 'user@example.com'
  }
]

// Helper function to verify user credentials
async function verifyUser(username, password) {
  const user = users.find(u => u.username === username)
  if (!user) return null
  
  const isValid = await bcrypt.compare(password, user.password)
  return isValid ? user : null
}

// Helper function to generate authorization code
function generateAuthCode() {
  return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15)
}

// Constants for token validation
const GLOBUS_TOKEN_URL = 'http://rast.nmpdr.org/goauth/token?grant_type=client_credentials'
const GLOBUS_PROFILE_URL = 'http://rast.nmpdr.org/users'
const ROLE_SERVICE_URL = 'https://kbase.us/services/authorization/Roles'

// Token validation function
function validateToken(token) {
  try {
    // Check if token exists
    if (!token) {
      return { valid: false, error: 'Token is required' }
    }

    // Parse token format: un=username|tokenid=uuid|expiry=timestamp|client_id=client|token_type=Bearer|SigningSubject=signer_url|sig=signature
    const tokenParts = token.split('|')
    
    if (tokenParts.length !== 7) {
      return { valid: false, error: 'Invalid token format. Expected 7 parts separated by |' }
    }

    // Parse each part
    const tokenData = {}
    for (const part of tokenParts) {
      const [key, value] = part.split('=')
      if (!key || !value) {
        return { valid: false, error: `Invalid token part format: ${part}` }
      }
      tokenData[key] = value
    }

    // Validate required fields
    const requiredFields = ['un', 'tokenid', 'expiry', 'client_id', 'token_type', 'SigningSubject', 'sig']
    for (const field of requiredFields) {
      if (!tokenData[field]) {
        return { valid: false, error: `Missing required field: ${field}` }
      }
    }

    // Validate token_type
    if (tokenData.token_type !== 'Bearer') {
      return { valid: false, error: 'Invalid token_type. Must be Bearer' }
    }

    // Validate expiry timestamp
    const expiryTime = parseInt(tokenData.expiry)
    if (isNaN(expiryTime)) {
      return { valid: false, error: 'Invalid expiry timestamp format' }
    }

    const currentTime = Math.floor(Date.now() / 1000) // Current time in seconds
    if (expiryTime < currentTime) {
      return { valid: false, error: 'Token has expired' }
    }

    // Validate UUID format for tokenid
    const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
    if (!uuidRegex.test(tokenData.tokenid)) {
      return { valid: false, error: 'Invalid tokenid format. Must be a valid UUID' }
    }

    // Validate signature format (basic check - should be base64 or hex)
    const sigRegex = /^[A-Za-z0-9+/=]+$|^[0-9a-fA-F]+$/
    if (!sigRegex.test(tokenData.sig)) {
      return { valid: false, error: 'Invalid signature format' }
    }

    // Calculate time until expiry
    const timeUntilExpiry = expiryTime - currentTime
    const hoursUntilExpiry = Math.floor(timeUntilExpiry / 3600)
    const minutesUntilExpiry = Math.floor((timeUntilExpiry % 3600) / 60)

    return {
      valid: true,
      tokenData: {
        username: tokenData.un,
        tokenId: tokenData.tokenid,
        expiry: expiryTime,
        clientId: tokenData.client_id,
        tokenType: tokenData.token_type,
        signingSubject: tokenData.SigningSubject,
        signature: tokenData.sig,
        timeUntilExpiry: timeUntilExpiry,
        hoursUntilExpiry: hoursUntilExpiry,
        minutesUntilExpiry: minutesUntilExpiry
      }
    }

  } catch (error) {
    return { 
      valid: false, 
      error: `Token validation error: ${error.message}` 
    }
  }
}

// Helper function to extract token from Authorization header
function extractTokenFromHeader(authHeader) {
  if (!authHeader) {
    return null
  }
  
  const parts = authHeader.split(' ')
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return null
  }
  
  return parts[1]
}

// Middleware to validate tokens
function validateTokenMiddleware(req, res, next) {
  const authHeader = req.headers.authorization
  const token = extractTokenFromHeader(authHeader)
  
  if (!token) {
    return res.status(401).json({ 
      error: 'unauthorized', 
      error_description: 'Authorization header with Bearer token is required' 
    })
  }
  
  const validation = validateToken(token)
  
  if (!validation.valid) {
    return res.status(401).json({ 
      error: 'invalid_token', 
      error_description: validation.error 
    })
  }
  
  // Add token data to request object for use in route handlers
  req.tokenData = validation.tokenData
  next()
}

// Health check
app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok' })
})

app.post('/oauth2/register', (req, res) => {
    // Get parameters from request
    const { redirect_uris, client_name, grant_types, response_types } = req.body;
    
    // redirect_uris is required
    if (!redirect_uris) {
        return res.status(400).json({ error: 'redirect_uris is required' });
    }
    
    // Generate client ID
    const client_id = 'client_' + Math.random().toString(36).substr(2, 9);
    
    // Build response with defaults
    const response = {
        client_id,
        redirect_uris,
        grant_types: grant_types || ['authorization_code'],
        response_types: response_types || ['code'],
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        ...(client_name && { client_name })
    };

    res.status(201).json(response);
});

// OAuth 2.0 Authorization Endpoint
app.get('/oauth2/authorize', (req, res) => {
  const { client_id, response_type, redirect_uri, state, scope } = req.query;
  
  // Validate required parameters
  if (!client_id || !response_type || !redirect_uri) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'Missing required parameters' })
  }

  // Check if user is authenticated
  if (!req.session.userId) {
    // Redirect to login page with OAuth2 parameters
    const loginUrl = new URL('/oauth2/login', `https://dev-6.bv-brc.org/login`)
    loginUrl.searchParams.set('client_id', client_id)
    loginUrl.searchParams.set('response_type', response_type)
    loginUrl.searchParams.set('redirect_uri', redirect_uri)
    if (state) loginUrl.searchParams.set('state', state)
    if (scope) loginUrl.searchParams.set('scope', scope)
    
    return res.redirect(loginUrl.toString())
  }

  // User is authenticated, proceed with authorization
  if (response_type === 'code') {
    // Generate authorization code
    const authCode = generateAuthCode()
    
    // Store authorization code with user info (in production, use database)
    req.session.authCode = {
      code: authCode,
      client_id,
      user_id: req.session.userId,
      redirect_uri,
      scope,
      expires_at: Date.now() + 10 * 60 * 1000 // 10 minutes
    }
    
    // Build redirect URI with authorization code
    const redirectUrl = new URL(redirect_uri)
    redirectUrl.searchParams.set('code', authCode)
    if (state) redirectUrl.searchParams.set('state', state)
    
    return res.redirect(redirectUrl.toString())
  }

  return res.status(400).json({ error: 'unsupported_response_type' })
});

// Login handler
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await verifyUser(username, password);
  if (!user) {
    return res.status(401).json({ error: 'invalid_credentials' });
  }
  req.session.userId = user.id;
  req.session.username = user.username;
});

app.post('/oauth2/login', async (req, res) => {
  const { username, password, client_id, response_type, redirect_uri, state, scope } = req.body;
  
  try {
    // Verify user credentials
    const user = await verifyUser(username, password)
    
    if (!user) {
      const errorUrl = new URL('/oauth2/login', `http://localhost:${port}`)
      errorUrl.searchParams.set('error', encodeURIComponent('Invalid username or password'))
      if (client_id) errorUrl.searchParams.set('client_id', client_id)
      if (response_type) errorUrl.searchParams.set('response_type', response_type)
      if (redirect_uri) errorUrl.searchParams.set('redirect_uri', redirect_uri)
      if (state) errorUrl.searchParams.set('state', state)
      if (scope) errorUrl.searchParams.set('scope', scope)
      
      return res.redirect(errorUrl.toString())
    }
    
    // Set user session
    req.session.userId = user.id
    req.session.username = user.username
    
    // If this is part of OAuth2 flow, redirect back to authorize
    if (client_id && response_type && redirect_uri) {
      const authUrl = new URL('/oauth2/authorize', `http://localhost:${port}`)
      authUrl.searchParams.set('client_id', client_id)
      authUrl.searchParams.set('response_type', response_type)
      authUrl.searchParams.set('redirect_uri', redirect_uri)
      if (state) authUrl.searchParams.set('state', state)
      if (scope) authUrl.searchParams.set('scope', scope)
      
      return res.redirect(authUrl.toString())
    }
    
    // If not OAuth2 flow, redirect to dashboard or home
    res.redirect('/dashboard')
    
  } catch (error) {
    console.error('Login error:', error)
    const errorUrl = new URL('/oauth2/login', `http://localhost:${port}`)
    errorUrl.searchParams.set('error', encodeURIComponent('Login failed. Please try again.'))
    res.redirect(errorUrl.toString())
  }
});

// Logout handler
app.post('/oauth2/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: 'logout_failed' })
    }
    res.redirect('/oauth2/login')
  })
});

// OAuth 2.0 Token Endpoint
app.post('/oauth2/token', (req, res) => {
  const { grant_type, code, client_id, redirect_uri } = req.body;
  
  if (grant_type !== 'authorization_code') {
    return res.status(400).json({ 
      error: 'unsupported_grant_type',
      error_description: 'Only authorization_code grant type is supported'
    })
  }
  
  if (!code || !client_id || !redirect_uri) {
    return res.status(400).json({ 
      error: 'invalid_request',
      error_description: 'Missing required parameters'
    })
  }
  
  // In production, validate authorization code from database
  // For now, we'll use a simple validation
  if (!code || code.length < 10) {
    return res.status(400).json({ 
      error: 'invalid_grant',
      error_description: 'Invalid authorization code'
    })
  }
  
  // Generate access token (in production, use proper JWT with claims)
  const accessToken = jwt.sign(
    { 
      sub: 'user123', // user ID
      client_id,
      scope: 'read write',
      iat: Math.floor(Date.now() / 1000)
    },
    process.env.JWT_SECRET || 'your-jwt-secret-change-in-production',
    { expiresIn: '1h' }
  )
  
  // Generate refresh token
  const refreshToken = jwt.sign(
    { 
      sub: 'user123',
      client_id,
      type: 'refresh'
    },
    process.env.JWT_SECRET || 'your-jwt-secret-change-in-production',
    { expiresIn: '7d' }
  )
  
  res.status(200).json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    refresh_token: refreshToken,
    scope: 'read write'
  })
})

// Dashboard (protected route)
app.get('/dashboard', (req, res) => {
  if (!req.session.userId) {
    return res.redirect('/oauth2/login')
  }
  
  res.json({
    message: 'Welcome to your dashboard!',
    user: {
      id: req.session.userId,
      username: req.session.username
    }
  })
})

// OpenID Connect Discovery
app.get('/.well-known/openid-configuration', (req, res) => {
  const issuer = process.env.ISSUER || `http://localhost:${port}`
  res.status(200).json({
    issuer,
    authorization_endpoint: `${issuer}/oauth2/authorize`,
    token_endpoint: `${issuer}/oauth2/token`,
    userinfo_endpoint: `${issuer}/oauth2/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256']
  })
})

// Minimal error handler
app.use((err, req, res, next) => {
  const status = err && err.status ? err.status : 500
  res.status(status).json({ error: 'server_error' })
})

app.listen(port, () => {
  // eslint-disable-next-line no-console
  console.log(`OAuth server listening on ${port}`)
})


