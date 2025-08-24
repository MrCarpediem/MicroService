const express = require('express');
const Joi = require('joi');
const User = require('../models/User');
const Role = require('../models/Role');
const { authenticate } = require('../middleware/auth');
const { authorize } = require('../middleware/rbac');

const router = express.Router();

// All admin routes require authentication and admin role
router.use(authenticate);
router.use((req, res, next) => {
  if (req.user.role.name !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
});

// Validation schemas
const roleSchema = Joi.object({
  name: Joi.string().min(2).max(30).required(),
  description: Joi.string().optional(),
  permissions: Joi.array().items(
    Joi.object({
      resource: Joi.string().required(),
      actions: Joi.array().items(
        Joi.string().valid('create', 'read', 'update', 'delete')
      ).required()
    })
  ).required()
});

const bulkActionSchema = Joi.object({
  userIds: Joi.array().items(Joi.string().required()).min(1).required(),
  action: Joi.string().valid('activate', 'deactivate', 'delete').required()
});

// @route   GET /api/admin/dashboard
// @desc    Get admin dashboard statistics
// @access  Private/Admin
router.get('/dashboard', async (req, res) => {
  try {
    const [
      totalUsers,
      activeUsers,
      inactiveUsers,
      usersByRole,
      recentUsers
    ] = await Promise.all([
      User.countDocuments(),
      User.countDocuments({ isActive: true }),
      User.countDocuments({ isActive: false }),
      User.aggregate([
        { $lookup: { from: 'roles', localField: 'role', foreignField: '_id', as: 'role' } },
        { $unwind: '$role' },
        { $group: { _id: '$role.name', count: { $sum: 1 } } },
        { $sort: { count: -1 } }
      ]),
      User.find()
        .populate('role')
        .sort({ createdAt: -1 })
        .limit(5)
        .select('name email role isActive createdAt')
    ]);

    res.json({
      statistics: {
        totalUsers,
        activeUsers,
        inactiveUsers,
        usersByRole: usersByRole.reduce((acc, item) => {
          acc[item._id] = item.count;
          return acc;
        }, {})
      },
      recentUsers
    });

  } catch (error) {
    console.error('Dashboard error:', error);
    res.status(500).json({ error: 'Server error fetching dashboard data' });
  }
});

// @route   GET /api/admin/users/stats
// @desc    Get detailed user statistics
// @access  Private/Admin
router.get('/users/stats', async (req, res) => {
  try {
    const { timeframe = '30d' } = req.query;
    
    let dateFilter = {};
    const now = new Date();
    
    switch (timeframe) {
      case '7d':
        dateFilter = { createdAt: { $gte: new Date(now - 7 * 24 * 60 * 60 * 1000) } };
        break;
      case '30d':
        dateFilter = { createdAt: { $gte: new Date(now - 30 * 24 * 60 * 60 * 1000) } };
        break;
      case '90d':
        dateFilter = { createdAt: { $gte: new Date(now - 90 * 24 * 60 * 60 * 1000) } };
        break;
    }

    const [
      newUsers,
      registrationTrend,
      loginActivity
    ] = await Promise.all([
      User.countDocuments(dateFilter),
      User.aggregate([
        { $match: dateFilter },
        {
          $group: {
            _id: {
              year: { $year: '$createdAt' },
              month: { $month: '$createdAt' },
              day: { $dayOfMonth: '$createdAt' }
            },
            count: { $sum: 1 }
          }
        },
        { $sort: { '_id.year': 1, '_id.month': 1, '_id.day': 1 } }
      ]),
      User.aggregate([
        { $match: { lastLogin: { $exists: true } } },
        {
          $group: {
            _id: {
              year: { $year: '$lastLogin' },
              month: { $month: '$lastLogin' },
              day: { $dayOfMonth: '$lastLogin' }
            },
            activeUsers: { $sum: 1 }
          }
        },
        { $sort: { '_id.year': -1, '_id.month': -1, '_id.day': -1 } },
        { $limit: 30 }
      ])
    ]);

    res.json({
      timeframe,
      newUsers,
      registrationTrend,
      loginActivity
    });

  } catch (error) {
    console.error('User stats error:', error);
    res.status(500).json({ error: 'Server error fetching user statistics' });
  }
});

// @route   POST /api/admin/users/bulk-action
// @desc    Perform bulk actions on users
// @access  Private/Admin
router.post('/users/bulk-action', async (req, res) => {
  try {
    const { error } = bulkActionSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ 
        error: 'Validation Error',
        details: error.details.map(d => d.message)
      });
    }

    const { userIds, action } = req.body;

    // Prevent admin from performing bulk actions on themselves
    if (userIds.includes(req.user._id.toString())) {
      return res.status(400).json({ error: 'Cannot perform bulk action on your own account' });
    }

    let result;
    switch (action) {
      case 'activate':
        result = await User.updateMany(
          { _id: { $in: userIds } },
          { isActive: true }
        );
        break;
      
      case 'deactivate':
        result = await User.updateMany(
          { _id: { $in: userIds } },
          { isActive: false }
        );
        break;
      
      case 'delete':
        // Check if trying to delete other admins
        const adminRole = await Role.findOne({ name: 'admin' });
        const adminUsers = await User.find({
          _id: { $in: userIds },
          role: adminRole._id
        });

        if (adminUsers.length > 0) {
          return res.status(400).json({ 
            error: 'Cannot delete admin users through bulk action' 
          });
        }

        result = await User.deleteMany({ _id: { $in: userIds } });
        break;
    }

    res.json({
      message: `Bulk ${action} completed successfully`,
      affected: result.modifiedCount || result.deletedCount,
      total: userIds.length
    });

  } catch (error) {
    console.error('Bulk action error:', error);
    res.status(500).json({ error: 'Server error during bulk action' });
  }
});

// @route   GET /api/admin/roles
// @desc    Get all roles with permissions
// @access  Private/Admin
router.get('/roles', async (req, res) => {
  try {
    const roles = await Role.find().sort({ name: 1 });
    res.json({ roles });
  } catch (error) {
    console.error('Get roles error:', error);
    res.status(500).json({ error: 'Server error fetching roles' });
  }
});

// @route   POST /api/admin/roles
// @desc    Create new role
// @access  Private/Admin
router.post('/roles', async (req, res) => {
  try {
    const { error } = roleSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ 
        error: 'Validation Error',
        details: error.details.map(d => d.message)
      });
    }

    const { name, description, permissions } = req.body;

    // Check if role already exists
    const existingRole = await Role.findOne({ name: name.toLowerCase() });
    if (existingRole) {
      return res.status(400).json({ error: 'Role already exists' });
    }

    const role = new Role({
      name: name.toLowerCase(),
      description,
      permissions
    });

    await role.save();

    res.status(201).json({
      message: 'Role created successfully',
      role
    });

  } catch (error) {
    console.error('Create role error:', error);
    res.status(500).json({ error: 'Server error creating role' });
  }
});

// @route   PUT /api/admin/roles/:id
// @desc    Update role
// @access  Private/Admin
router.put('/roles/:id', async (req, res) => {
  try {
    const { error } = roleSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ 
        error: 'Validation Error',
        details: error.details.map(d => d.message)
      });
    }

    const { id } = req.params;
    const { name, description, permissions } = req.body;

    // Prevent updating core system roles
    const role = await Role.findById(id);
    if (!role) {
      return res.status(404).json({ error: 'Role not found' });
    }

    if (['admin', 'customer', 'seller'].includes(role.name)) {
      return res.status(400).json({ 
        error: 'Cannot modify core system roles' 
      });
    }

    const updatedRole = await Role.findByIdAndUpdate(
      id,
      { name: name.toLowerCase(), description, permissions },
      { new: true, runValidators: true }
    );

    res.json({
      message: 'Role updated successfully',
      role: updatedRole
    });

  } catch (error) {
    console.error('Update role error:', error);
    res.status(500).json({ error: 'Server error updating role' });
  }
});

// @route   DELETE /api/admin/roles/:id
// @desc    Delete role
// @access  Private/Admin
router.delete('/roles/:id', async (req, res) => {
  try {
    const { id } = req.params;

    const role = await Role.findById(id);
    if (!role) {
      return res.status(404).json({ error: 'Role not found' });
    }

    // Prevent deleting core system roles
    if (['admin', 'customer', 'seller', 'moderator'].includes(role.name)) {
      return res.status(400).json({ 
        error: 'Cannot delete core system roles' 
      });
    }

    // Check if any users have this role
    const usersWithRole = await User.countDocuments({ role: id });
    if (usersWithRole > 0) {
      return res.status(400).json({ 
        error: `Cannot delete role. ${usersWithRole} users are assigned to this role.` 
      });
    }

    await Role.findByIdAndDelete(id);

    res.json({ message: 'Role deleted successfully' });

  } catch (error) {
    console.error('Delete role error:', error);
    res.status(500).json({ error: 'Server error deleting role' });
  }
});

// @route   GET /api/admin/users/search
// @desc    Advanced user search and filtering
// @access  Private/Admin
router.get('/users/search', async (req, res) => {
  try {
    const {
      q = '',
      role,
      status,
      page = 1,
      limit = 20,
      sortBy = 'createdAt',
      sortOrder = 'desc'
    } = req.query;

    const query = {};

    // Text search
    if (q) {
      query.$or = [
        { name: { $regex: q, $options: 'i' } },
        { email: { $regex: q, $options: 'i' } }
      ];
    }

    // Role filter
    if (role) {
      const roleDoc = await Role.findOne({ name: role });
      if (roleDoc) query.role = roleDoc._id;
    }

    // Status filter
    if (status === 'active') query.isActive = true;
    if (status === 'inactive') query.isActive = false;

    const sortOptions = {};
    sortOptions[sortBy] = sortOrder === 'desc' ? -1 : 1;

    const [users, total] = await Promise.all([
      User.find(query)
        .populate('role')
        .sort(sortOptions)
        .limit(parseInt(limit))
        .skip((parseInt(page) - 1) * parseInt(limit)),
      User.countDocuments(query)
    ]);

    res.json({
      users,
      pagination: {
        currentPage: parseInt(page),
        totalPages: Math.ceil(total / parseInt(limit)),
        totalUsers: total,
        hasNext: parseInt(page) * parseInt(limit) < total,
        hasPrev: parseInt(page) > 1
      }
    });

  } catch (error) {
    console.error('User search error:', error);
    res.status(500).json({ error: 'Server error during user search' });
  }
});

// @route   POST /api/admin/users/:id/impersonate
// @desc    Generate impersonation token for user (for support purposes)
// @access  Private/Admin
router.post('/users/:id/impersonate', async (req, res) => {
  try {
    const { id } = req.params;

    const user = await User.findById(id).populate('role');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Don't allow impersonating other admins
    if (user.role.name === 'admin') {
      return res.status(400).json({ error: 'Cannot impersonate admin users' });
    }

    const { generateAccessToken } = require('../utils/jwt');
    const impersonationToken = generateAccessToken({
      userId: user._id,
      email: user.email,
      role: user.role.name,
      impersonatedBy: req.user._id
    });

    // Log the impersonation for audit trail
    console.log(`Admin ${req.user.email} impersonated user ${user.email} at ${new Date()}`);

    res.json({
      message: 'Impersonation token generated',
      impersonationToken,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });

  } catch (error) {
    console.error('Impersonation error:', error);
    res.status(500).json({ error: 'Server error during impersonation' });
  }
});

// @route   GET /api/admin/audit-log
// @desc    Get system audit log (if implemented)
// @access  Private/Admin
router.get('/audit-log', async (req, res) => {
  try {
    // This would require implementing an audit log system
    // For now, return placeholder
    res.json({
      message: 'Audit log feature not yet implemented',
      suggestion: 'Consider implementing audit logging middleware'
    });
  } catch (error) {
    console.error('Audit log error:', error);
    res.status(500).json({ error: 'Server error fetching audit log' });
  }
});

module.exports = router;