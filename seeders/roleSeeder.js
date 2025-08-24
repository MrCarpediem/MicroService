const mongoose = require('mongoose');
const Role = require('../models/Role');
require('dotenv').config();

const roles = [
  {
    name: 'admin',
    description: 'Super admin with full access',
    permissions: [
      { resource: 'users', actions: ['create', 'read', 'update', 'delete'] },
      { resource: 'products', actions: ['create', 'read', 'update', 'delete'] },
      { resource: 'orders', actions: ['create', 'read', 'update', 'delete'] },
      { resource: 'categories', actions: ['create', 'read', 'update', 'delete'] }
    ]
  },
  {
    name: 'seller',
    description: 'Can manage their own products',
    permissions: [
      { resource: 'products', actions: ['create', 'read', 'update'] },
      { resource: 'orders', actions: ['read', 'update'] }
    ]
  },
  {
    name: 'customer',
    description: 'Regular customer',
    permissions: [
      { resource: 'products', actions: ['read'] },
      { resource: 'orders', actions: ['create', 'read'] }
    ]
  },
  {
    name: 'moderator',
    description: 'Can moderate content',
    permissions: [
      { resource: 'products', actions: ['read', 'update'] },
      { resource: 'users', actions: ['read', 'update'] }
    ]
  }
];

const seedRoles = async () => {
  try {
    await mongoose.connect(process.env.MONGO_URI);
    console.log('Connected to MongoDB');

    // Clear existing roles
    await Role.deleteMany({});
    console.log('Cleared existing roles');

    // Insert new roles
    await Role.insertMany(roles);
    console.log('✅ Roles seeded successfully');

    process.exit(0);
  } catch (error) {
    console.error('❌ Error seeding roles:', error);
    process.exit(1);
  }
};

seedRoles();
