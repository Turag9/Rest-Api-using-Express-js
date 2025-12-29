require('dotenv').config();
const express=require('express');
const app=express();
const { z }=require('zod');
const port=8000;
const bcrypt=require('bcrypt');
const { PrismaClient } = require('@prisma/client');
const { PrismaPg } = require('@prisma/adapter-pg');
const { Pool } = require('pg');

// PostgreSQL connection
const pool = new Pool({
    connectionString: process.env.DATABASE_URL
});
const adapter = new PrismaPg(pool);
const prisma = new PrismaClient({ adapter });

app.use(express.json());

app.post('/auth/sign-in', async (req,res)=>{
    const signinschema=z.object({
        firstname: z.string().min(3),
        lastname: z.string().min(3),
        email: z.string().email(),
        password: z.string().min(6)
    });
    
    const {success, data, error} = signinschema.safeParse(req.body);
    
    if(!success){
        return res.status(400).json({
            message: "Validation failed",
            data: z.flattenError(error)
        });
    }
    const passwordHash= await bcrypt.hash(data.password,10);
    
    try {
        const user= await prisma.user.create({
            data: {
                firstname: data.firstname,
                lastname: data.lastname,
                email: data.email,
                password: passwordHash
            }
        });

        // Insert user into database
        res.json({
            message: "User created successfully",
            user: user,
        });
    } catch (err) {
        console.log("Database Error:", err);
        return res.status(500).json({
            message: "Database error",
            error: err.message
        });
    }
});

// READ - Get all users
app.get('/auth/users', async (req, res) => {
    try {
        const users = await prisma.user.findMany({
            select: {
                id: true,
                firstname: true,
                lastname: true,
                email: true,
                createdAt: true
            }
        });
        res.json({ users });
    } catch (err) {
        console.log("Database Error:", err);
        return res.status(500).json({
            message: "Database error",
            error: err.message
        });
    }
});

// READ - Get single user by ID
app.get('/auth/users/:id', async (req, res) => {
    const { id } = req.params;
    try {
        const user = await prisma.user.findUnique({
            where: { id: parseInt(id) },
            select: {
                id: true,
                firstname: true,
                lastname: true,
                email: true,
                createdAt: true
            }
        });
        
        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }
        
        res.json({ user });
    } catch (err) {
        console.log("Database Error:", err);
        return res.status(500).json({
            message: "Database error",
            error: err.message
        });
    }
});

// UPDATE - Update user by ID
app.put('/auth/users/:id', async (req, res) => {
    const { id } = req.params;
    
    const updateSchema = z.object({
        firstname: z.string().min(3).optional(),
        lastname: z.string().min(3).optional(),
        email: z.string().email().optional(),
        password: z.string().min(6).optional()
    });
    
    const { success, data, error } = updateSchema.safeParse(req.body);
    
    if (!success) {
        return res.status(400).json({
            message: "Validation failed",
            data: z.flattenError(error)
        });
    }
    
    try {
        // Check if user exists
        const existingUser = await prisma.user.findUnique({
            where: { id: parseInt(id) }
        });
        
        if (!existingUser) {
            return res.status(404).json({ message: "User not found" });
        }
        
        // Hash password if provided
        const updateData = { ...data };
        if (data.password) {
            updateData.password = await bcrypt.hash(data.password, 10);
        }
        
        const user = await prisma.user.update({
            where: { id: parseInt(id) },
            data: updateData,
            select: {
                id: true,
                firstname: true,
                lastname: true,
                email: true,
                updatedAt: true
            }
        });
        
        res.json({
            message: "User updated successfully",
            user
        });
    } catch (err) {
        console.log("Database Error:", err);
        if (err.code === 'P2002') {
            return res.status(400).json({ message: "Email already exists" });
        }
        return res.status(500).json({
            message: "Database error",
            error: err.message
        });
    }
});

// DELETE - Delete user by ID
app.delete('/auth/users/:id', async (req, res) => {
    const { id } = req.params;
    
    try {
        // Check if user exists
        const existingUser = await prisma.user.findUnique({
            where: { id: parseInt(id) }
        });
        
        if (!existingUser) {
            return res.status(404).json({ message: "User not found" });
        }
        
        await prisma.user.delete({
            where: { id: parseInt(id) }
        });
        
        res.json({ message: "User deleted successfully" });
    } catch (err) {
        console.log("Database Error:", err);
        return res.status(500).json({
            message: "Database error",
            error: err.message
        });
    }
});

app.listen(port,()=>{
    console.log(`Server is running at http://localhost:${port}`);
});
module.exports = app;