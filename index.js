const express = require("express")
const bodyParser = require("body-parser")
const bcrypt = require("bcrypt")
const jwt = require("jsonwebtoken")
const DB = require("better-sqlite3")


const app = express()
const db = new DB('app.db')
const SECRET = 'secretkeyofthedb'

// create the express app
app.use(express.json())

// setup database and create a table
db.prepare(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        username TEXT UNIQUE,
        password TEXT,
        fullname TEXT
    )
`).run()

function authenticate (req, res, next) {
    const authHeader = req.headers['authorization']
    if (!authHeader) return res.status(401).json({error: "No token provided"})

    const token = authHeader.split(" ")[1]
    jwt.verify(token, SECRET, (err, user) => {
        if (err) return res.status(403).json({error: "Invalid token"})
        req.user = user
        next()
    })
}

// creating API's

//registration API
app.post('/register', async (req, res) => {
    const { email, username, fullname, password } = req.body

    const hashedPassword = await bcrypt.hash(password, 10)
    try {

        db.prepare("Insert INTO users (email, username, fullname, password) VALUES (?, ?, ?, ?)")
            .run(email, username, fullname, hashedPassword)
        res.json({message: "User has been created"})

    } catch (err) {
        res.status(400).json({error: "Error creating account", err})
    }
})

//login API
app.post('/login', async (req, res) => {
    const { identifier, password } = req.body
    if(!identifier || !password) return res.json({error: "Missing fields"})

    const user = db.prepare("SELECT * FROM users where username = ? OR email = ?")
                    .get(identifier, identifier)
    if (!!user) return res.status(404).json({error: "User not found"})
    
    const valid = await bcrypt.compare(password, user.password)
    if(!valid) return res.status(400).json({message: "Invalid credentials"})
    
    const token = jwt.sign({ id: user.id }, SECRET, {expiresIn: "1h"})
    res.json({ token })
})


// fetch user
app.get("/profile", authenticate, (req, res) => {
    const user = db.prepare("SELECT * id username email fullname FROM users where id = ?")
                    .get(req.user.id)
    return res.json({user})
})

// update user
app.put("/profile", authenticate, (req, res) => {
    const { username, fullname } = req.body

    try {
        db.prepare("UPDATE users SET username = ?, fullname = ? WHERE id = ?")
            .run(username, fullname, req.user.id)
        return res.json({message: "User profile updated"})
    } catch (err) {
        return res.status(400).json({error: "Something went wrong, try again"})
    }
})


app.get("/health-check", (req, res) => {
    return res.json({message: "Health check passed"})
})


app.listen(3300, () => console.log("Server running on http://locahost:3000"))
