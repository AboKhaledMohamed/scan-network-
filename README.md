# NetDiag Pro - Network Diagnostics Platform

A comprehensive network diagnostics and security monitoring platform built with React, Node.js, and MongoDB.

## Features

- 🔐 **User Authentication**: Secure registration and login with JWT
- 📊 **Dashboard**: Real-time network monitoring and analytics
- 🛡️ **Security Tools**: Advanced security scanning and vulnerability assessment
- 🖥️ **Server Management**: Monitor and manage server infrastructure
- 🌐 **Network Monitoring**: Track network devices and traffic
- 📈 **Reports**: Generate comprehensive system reports
- 🚨 **Alerts**: Real-time notifications and alert management
- ⚙️ **Settings**: User profile and system configuration

## Prerequisites

Before running this application, make sure you have the following installed:

- **Node.js** (v14 or higher)
- **npm** or **yarn**

> **Note**: This application uses SQLite as the database, so no additional database installation is required!

## Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd netdiag-pro
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Set up environment variables (optional)**
   
   Create a `.env` file in the root directory:
   ```env
   JWT_SECRET=your-super-secret-jwt-key-change-this-in-production
   PORT=5000
   ```
   
   > **Note**: The application will work without the `.env` file using default values.

## Running the Application

### Development Mode

1. **Start the backend server (SQLite)**
   ```bash
   npm run server-sqlite
   ```

2. **In a new terminal, start the frontend**
   ```bash
   npm start
   ```

   Or run both simultaneously:
   ```bash
   npm run dev
   ```

3. **Access the application**
   - Frontend: http://localhost:3000
   - Backend API: http://localhost:5000

### Production Mode

1. **Build the frontend**
   ```bash
   npm run build
   ```

2. **Start the production server (SQLite)**
   ```bash
   npm run server-sqlite
   ```

## API Endpoints

### Authentication
- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - User login
- `GET /api/auth/profile` - Get user profile
- `PUT /api/auth/profile` - Update user profile
- `PUT /api/auth/change-password` - Change password

### Health Check
- `GET /api/health` - API health status

## Database Schema

### User Model (SQLite)
```sql
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fullName TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  company TEXT,
  password TEXT NOT NULL,
  role TEXT DEFAULT 'user',
  createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
  lastLogin DATETIME
);
```

## Security Features

- **Password Hashing**: Using bcryptjs for secure password storage
- **JWT Authentication**: Secure token-based authentication
- **Input Validation**: Server-side validation for all inputs
- **CORS Protection**: Cross-origin resource sharing protection
- **Environment Variables**: Secure configuration management

## Project Structure

```
netdiag-pro/
├── src/
│   ├── components/          # React components
│   │   ├── NetDiagPro.jsx   # Main dashboard
│   │   ├── SignIn.jsx       # Login page
│   │   ├── Register.jsx     # Registration page
│   │   ├── SecurityTools.jsx
│   │   ├── Servers.jsx
│   │   ├── Network.jsx
│   │   ├── Reports.jsx
│   │   ├── Alerts.jsx
│   │   └── Settings.jsx
│   ├── services/
│   │   └── api.js          # API service
│   ├── App.js              # Main app component
│   └── index.js            # App entry point
├── server.js               # Express server
├── package.json
└── README.md
```

## Technologies Used

### Frontend
- **React** - UI framework
- **Tailwind CSS** - Styling
- **Lucide React** - Icons
- **Recharts** - Data visualization

### Backend
- **Node.js** - Runtime environment
- **Express** - Web framework
- **SQLite** - Database
- **bcryptjs** - Password hashing
- **jsonwebtoken** - JWT authentication
- **cors** - Cross-origin resource sharing

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is licensed under the MIT License.

## Support

For support and questions, please open an issue in the repository. 