# Node.js Authentication & Authorization API

An authentication and authorization system built with Node.js, Express, TypeScript, and MongoDB. Features include email/password authentication, Google OAuth, JWT tokens, two-factor authentication (2FA), email verification, and role-based access control.

## Features

- **Email/Password Authentication**: Register and login with email and password
- **Google OAuth 2.0**: Sign in with Google account
- **JWT Authentication**: Access tokens (30m) and refresh tokens (1d)
- **Two-Factor Authentication (2FA)**: TOTP-based 2FA using authenticator apps
- **Email Verification**: Email confirmation during registration
- **Password Reset**: Secure password reset flow with time-limited tokens
- **Role-Based Access Control (RBAC)**: User and admin roles
- **Token Versioning**: Invalidate all user sessions on password reset
- **Secure Password Hashing**: Using Argon2 algorithm

## Tech Stack

- **Runtime**: Node.js with TypeScript
- **Framework**: Express.js
- **Database**: MongoDB with Mongoose ODM
- **Authentication**: JWT (jsonwebtoken)
- **Password Hashing**: Argon2
- **2FA**: OTPLib (TOTP implementation)
- **OAuth**: Google Auth Library
- **Email**: Nodemailer
- **Validation**: Zod
- **Package Manager**: pnpm

## Prerequisites

- Node.js (v18 or higher)
- MongoDB (local or Atlas)
- pnpm (v10.20.0 or higher)
- SMTP server credentials (for email functionality)
- Google OAuth credentials (for Google sign-in)

## Installation

1. Clone the repository:
```bash
git clone <your-repo-url>
cd nodejs-authentication-authorization
```

2. Install dependencies:
```bash
pnpm install
```

3. Create a `.env` file in the root directory:
```bash
cp .env.example .env
```

4. Configure your environment variables in `.env`:
```env
NODE_ENV=development
PORT=5000
MONGO_URI=mongodb://localhost:27017/auth-db
JWT_ACCESS_SECRET=your-super-secret-access-key-min-32-chars
JWT_REFRESH_SECRET=your-super-secret-refresh-key-min-32-chars
SMTP_HOST=smtp.mailtrap.io
SMTP_PORT=2525
SMTP_USER=your-smtp-username
SMTP_PASS=your-smtp-password
EMAIL_FROM="My App <no-reply@myapp.com>"
APP_URL=http://localhost:5000
GOOGLE_CLIENT_ID=your-google-client-id
GOOGLE_CLIENT_SECRET=your-google-client-secret
GOOGLE_REDIRECT_URI=http://localhost:5000/auth/google/callback
```

## Running the Application

### Development Mode
```bash
pnpm run dev
```

### Production Build
```bash
pnpm run build
pnpm run start
```

The server will start on `http://localhost:5000` (or your configured PORT).

## API Endpoints

### Authentication

#### Register User
```http
POST /auth/register
Content-Type: application/json

{
  "name": "John Doe",
  "email": "john@example.com",
  "password": "password123"
}
```

**Response:**
```json
{
  "message": "User registered",
  "user": {
    "id": "user_id",
    "email": "john@example.com",
    "role": "user",
    "isEmailVerified": false
  }
}
```

#### Verify Email
```http
GET /auth/verify-email?token=<verification_token>
```

#### Login
```http
POST /auth/login
Content-Type: application/json

{
  "email": "john@example.com",
  "password": "password123",
  "twoFactorCode": "123456"  // Optional: only if 2FA is enabled
}
```

**Response:**
```json
{
  "message": "Login successfully done",
  "accessToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "user": {
    "id": "user_id",
    "email": "john@example.com",
    "role": "user",
    "isEmailVerified": true,
    "twoFactorEnabled": false
  }
}
```

*Note: Refresh token is set as httpOnly cookie*

#### Refresh Access Token
```http
POST /auth/refresh
Cookie: refreshToken=<refresh_token>
```

#### Logout
```http
POST /auth/logout
```

#### Forgot Password
```http
POST /auth/forgot-password
Content-Type: application/json

{
  "email": "john@example.com"
}
```

#### Reset Password
```http
POST /auth/reset-password
Content-Type: application/json

{
  "token": "reset_token_from_email",
  "password": "newpassword123"
}
```

### Google OAuth

#### Start Google OAuth Flow
```http
GET /auth/google
```
*Redirects to Google sign-in page*

#### Google OAuth Callback
```http
GET /auth/google/callback?code=<google_auth_code>
```
*Handled automatically after Google authentication*

### Two-Factor Authentication (2FA)

#### Setup 2FA
```http
POST /auth/2fa/setup
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "message": "2FA setup is done",
  "otpAuthUrl": "otpauth://totp/NodeAdvancedAuthApp:john@example.com?secret=...",
  "secret": "JBSWY3DPEHPK3PXP"
}
```

*Use `otpAuthUrl` to generate QR code for authenticator apps (Google Authenticator, Authy, etc.)*

#### Verify and Enable 2FA
```http
POST /auth/2fa/verify
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "code": "123456"
}
```

### User Routes

#### Get Current User
```http
GET /user/me
Authorization: Bearer <access_token>
```

### Admin Routes

#### Get All Users (Admin Only)
```http
GET /admin/users
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "users": [
    {
      "id": "user_id",
      "email": "john@example.com",
      "role": "admin",
      "isEmailVerified": true,
      "createdAt": "2024-01-15T10:30:00.000Z"
    }
  ]
}
```

## Project Structure

```
src/
├── auth/
│   ├── auth.controller.ts    # Authentication handlers
│   └── auth.schema.ts         # Zod validation schemas
├── lib/
│   ├── email.ts               # Email sending utility
│   ├── password-hash.ts       # Password hashing utilities
│   └── token.ts               # JWT token creation/verification
├── middleware/
│   ├── require-auth.ts        # Authentication middleware
│   └── require-role.ts        # Role-based authorization middleware
├── models/
│   └── user.model.ts          # User MongoDB schema
├── routes/
│   ├── admin.routes.ts        # Admin endpoints
│   ├── auth.routes.ts         # Authentication endpoints
│   └── user.routes.ts         # User endpoints
├── config/
│   └── database.ts            # MongoDB connection
└── server.ts                  # Application entry point
```

## Security Features

### Password Security
- **Argon2 hashing**: Industry-standard password hashing algorithm
- **Timing attack prevention**: Dummy hash computation when user doesn't exist

### Token Security
- **Short-lived access tokens**: 30 minutes expiration
- **Refresh token rotation**: New refresh token issued on each refresh
- **Token versioning**: Invalidate all sessions on password reset
- **httpOnly cookies**: Refresh tokens stored in secure httpOnly cookies

### 2FA Security
- **TOTP standard**: RFC 6238 compliant
- **Time-drift tolerance**: ±1 window (90 seconds total)
- **Secret storage**: Encrypted storage in database

### Additional Security
- **Email verification**: Prevents fake account creation
- **Password reset tokens**: SHA-256 hashed, 15-minute expiration
- **Role-based access**: Separate user and admin permissions
- **Input validation**: Zod schema validation on all inputs

## Database Schema

### User Model
```typescript
{
  email: String (unique, required)
  passwordHash: String (required)
  role: "user" | "admin" (default: "user")
  isEmailVerified: Boolean (default: false)
  name: String (optional)
  twoFactorEnabled: Boolean (default: false)
  twoFactorSecret: String (optional)
  tokenVersion: Number (default: 0)
  resetPasswordToken: String (optional)
  resetPasswordExpires: Date (optional)
  timestamps: true
}
```

## Setting Up Google OAuth

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select existing one
3. Enable Google+ API
4. Go to Credentials → Create Credentials → OAuth 2.0 Client ID
5. Set authorized redirect URI: `http://localhost:5000/auth/google/callback`
6. Copy Client ID and Client Secret to your `.env` file

## Setting Up SMTP for Emails

### Development (Mailtrap)
1. Sign up at [mailtrap.io](https://mailtrap.io/)
2. Get SMTP credentials from your inbox
3. Add to `.env`:
```env
SMTP_HOST=sandbox.smtp.mailtrap.io
SMTP_PORT=2525
SMTP_USER=your_username
SMTP_PASS=your_password
```

### Production (Gmail)
1. Enable 2FA on your Gmail account
2. Generate an App Password
3. Add to `.env`:
```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_email@gmail.com
SMTP_PASS=your_app_password
```

## Testing 2FA Setup

### Step 1: Setup 2FA
Login and call the setup endpoint with your access token:

```http
POST /auth/2fa/setup
Authorization: Bearer <your_access_token>
```

**Response:**
```json
{
  "message": "2FA setup is done",
  "otpAuthUrl": "otpauth://totp/NodeAdvancedAuthApp:tundejames%40example.com?secret=O4D5ICGK3M&period=30&digits=6&algorithm=SHA1&issuer=NodeAdvancedAuthApp",
  "secret": "O4D5ICGK3M"
}
```

### Step 2: Generate QR Code
Create a script file `scripts/totp-qr.ts`:

```typescript
import QRCode from "qrcode";

const url = process.argv[2];

if (!url) {
  console.error("Usage: ts-node scripts/totp-qr.ts <otpauth_url>");
  process.exit(1);
}

QRCode.toString(url, { type: "terminal" }, (err, qr) => {
  if (err) {
    console.error("Error generating QR code:", err);
    process.exit(1);
  }
  console.log("\nScan this QR code with your authenticator app:\n");
  console.log(qr);
});
```

Run the script with the `otpAuthUrl` from the setup response:

```bash
pnpm dlx ts-node scripts/totp-qr.ts "otpauth://totp/NodeAdvancedAuthApp:tundejames%40example.com?secret=O4D5ICGK3M&period=30&digits=6&algorithm=SHA1&issuer=NodeAdvancedAuthApp"
```

This will display a QR code in your terminal.

### Step 3: Scan QR Code
1. Open your authenticator app (Google Authenticator, Authy, Microsoft Authenticator, etc.)
2. Select "Scan QR Code" or "Add Account"
3. Scan the QR code displayed in your terminal
4. The app will show a 6-digit code that refreshes every 30 seconds

### Step 4: Verify and Enable 2FA
Use the 6-digit code from your authenticator app:

```http
POST /auth/2fa/verify
Authorization: Bearer <your_access_token>
Content-Type: application/json

{
  "code": "123456"
}
```

**Response:**
```json
{
  "message": "2FA enabled successfully",
  "twoFactorEnabled": true
}
```

### Step 5: Login with 2FA
Now that 2FA is enabled, you **must** provide the `twoFactorCode` when logging in:

```http
POST /auth/login
Content-Type: application/json

{
  "email": "tundejames@example.com",
  "password": "yourpassword",
  "twoFactorCode": "123456"
}
```

**Without the 2FA code, login will fail:**
```json
{
  "message": "Two factor code is required"
}
```

### Alternative: Manual Entry
If you can't scan the QR code, manually enter the `secret` in your authenticator app:
1. Select "Enter a setup key" or "Manual entry"
2. Account name: `NodeAdvancedAuthApp`
3. Your email: `tundejames@example.com`
4. Secret key: `O4D5ICGK3M` (from setup response)
5. Time-based: Yes

## License

ISC

## Support

For issues and questions:
- Open an issue on GitHub
- Check existing issues for solutions
- Review the "Common Issues" section above

---

Built with ❤️ using Node.js, Express, and TypeScript