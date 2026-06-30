# KrishNova CRM

An enterprise-grade customer relationship management (CRM) and agent client message sender built with Flask and SQLite. It provides a secure, multi-role dashboard system (Super Admin, Admin, and Employee) to manage agents, assign tasks, track attendance, log activity, and send customized messages to clients.

## Features

- **Triple-Role Authentication**:
  - **Super Admin**: System-wide dashboard, database backup, activity logs, login history, and global user management.
  - **Admin**: Branch-restricted dashboard (e.g., Jagatpura or Vaishali), employee onboarding, task assignment, and branch reports.
  - **Employee**: Client messaging, daily task management, attendance check-in, and profile updates.
- **Enterprise-Grade Messaging**:
  - Integrated English and Hindi client message templates with full formatting, emojis, and dynamic placeholders.
  - One-click **Send WhatsApp** (fully URL-encoded) and **Send Email** integrations.
- **Report Hub**:
  - Interactive client visit log viewer.
  - Export reports directly as print-ready **PDFs** or download as **Excel/CSV** spreadsheets.
- **Security & Performance**:
  - Secure PBKDF2 password hashing.
  - OTP-based password recovery flow with a 60-second resend cooldown and request rate limiting.
  - Full SQL Injection and XSS protection.
  - Sleek top-aligned progress loading bar for all API calls.

## Requirements

- Python 3.8 or higher
- Flask and Werkzeug (listed in `requirements.txt`)

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/your-username/krishnova-crm.git
   cd krishnova-crm
   ```

2. Set up a virtual environment (optional but recommended):
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Configure environment variables (optional for SMTP):
   - Copy `.env.example` to `.env` and fill in your SMTP credentials.

## Run Instructions

Start the backend server:
```bash
python server.py
```

The application will start on **http://localhost:5000**.
The SQLite database (`database.db`) will be automatically created and seeded with default accounts on the first startup.

## Technologies Used

- **Frontend**: HTML5, CSS3, Vanilla JavaScript (fetch API, progress bars, interactive modals)
- **Backend**: Python, Flask, Werkzeug (Security, Session Management)
- **Database**: SQLite3
- **DevOps**: Git, GitHub
