const express = require('express');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const db = require('./db');
const path = require('path');
const PORT = process.env.PORT || 3000;
require('dotenv').config();

const app = express();

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static('public'));

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true
}));

// Register Route
app.post('/register', async (req, res) => {
    const { name, email, password } = req.body;

    try {
        // Check if user exists
        const checkUser = "SELECT * FROM users WHERE email = ?";
        db.query(checkUser, [email], async (err, results) => {
            if (err) return res.send(err);

            if (results.length > 0) {
                return res.send("User already exists");
            }

            // Hash password
            const hashedPassword = await bcrypt.hash(password, 10);

            // Insert user
            const insertQuery = "INSERT INTO users (name, email, password) VALUES (?, ?, ?)";
            db.query(insertQuery, [name, email, hashedPassword], (err, result) => {
                if (err) return res.send(err);

                res.send("User Registered Successfully!");
            });
        });

    } catch (error) {
        res.send("Error: " + error.message);
    }
});


app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});


app.post('/login', (req, res) => {
    const { email, password } = req.body;
    const query = "SELECT * FROM users WHERE email = ?";
    db.query(query, [email], async (err, results) => {
        if (err) return res.send(err);

        if (results.length === 0) {
            return res.send("User not found");
        }

        const user = results[0];

        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            return res.send("Wrong password");
        }

        // Store user in session
        req.session.user = user;

        res.send("Login Successful 🎉");
    });
});


app.get('/dashboard', (req, res) => {
    if (!req.session.user) {
        return res.send("Please login first");
    }

    res.send("Welcome " + req.session.user.name);
});
// Start server
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});