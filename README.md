# Taskboard

A task management web app by Mathan Kumar K.

## Features
- User authentication (register/login, salted SHA-256 passwords, expiring session)
- Authorization (users see only their own tasks; first account is admin and can see all)
- Task CRUD with creature stickers, due dates and status
- Real-time sync between open tabs (BroadcastChannel)
- Responsive layout, five colour palettes, notifications with undo, sound jingles, interactive bubbles

## Run
Open `index.html` in a browser. No build step or server needed.

## Structure
- `index.html` page markup
- `css/style.css` styles and palettes
- `js/app.js` logic (auth, tasks, notifications, sounds, bubbles)

Data is stored in the browser's localStorage.

(c) 2026 Mathan Kumar K. All rights reserved.
