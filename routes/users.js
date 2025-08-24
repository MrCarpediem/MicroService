const express = require('express');
const Joi = require('joi');
const User = require('../models/User');
const Role = require('../models/Role');
const { authenticate } = require('../middleware/auth');
const { authorize } = require('../middleware/rbac');

const router = express.Router();

// Validation schemas
const updateUserSchema = Joi.object({
  name: Joi.string().min(2).max(50).optional(),
  email: Joi.string().email().optional(),
  role: Joi.string().optional(),
  isActive: Joi.boolean().optional(),
  profile: Joi.object({
    phone: Joi.string().pattern(/^[0-9]{10}$/).optional(),
    address: Joi.object({
      street: Joi.string().optional(),
      city: Joi.string().optional(),
      state: Joi.string().optional(),
      pincode: Joi.string().pattern(/^[0-9]{6}$/).optional(),
      country: Joi.string().optional()
    }).optional()
  }).optional()
});

// @route   GET /api/users
// @desc    Get all users with pagination and filtering
// @access  Private/Admin
router.get('/', authenticate, authorize('users', 'read'), async (req, res) => {
  try {
    const { 
      page = 1, 
      limit = 10, 
      role, 
      search, 
      status, 
      sortBy = 'createdAt',
      sortOrder = 'desc'
    } = req.query;

    const query = {};
    
    // Role filter
    if (role) {
      const roleDoc = await Role.findOne({ name: role });
      if (roleDoc) query.role = roleDoc._id;
    }

    // Status filter
    if (status) {
      query.isActive = status === 'active';
    }

    // Search filter
    if (search) {
      query.$or = [
        { name: { $regex: search, $options: 'i' } },
        { email: { $regex: search, $options: 'i' } }
      ];
    }

    // Sort options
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
      users: users.map(user => ({
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        isActive: user.isActive,
        profile: user.profile,
        lastLogin: user.lastLogin,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt
      })),
      pagination: {
        currentPage: parseInt(page),
        totalPages: Math.ceil(total / parseInt(limit)),
        totalUsers: total,
        limit: parseInt(limit),
        hasNext: parseInt(page) * parseInt(limit) < total,
        hasPrev: parseInt(page) > 1
      }
    });

  } catch (error) {
    console.error('Get users error:', error);
    res.status(500).json({ error: 'Server error fetching users' });
  }
});

// @route   GET /api/users/summary
// @desc    Get users summary statistics
// @access  Private/Admin
router.get('/summary', authenticate, authorize('users', 'read'), async (req, res) => {
  try {
    const [totalUsers, activeUsers, usersByRole] = await Promise.all([
      User.countDocuments(),
      User.countDocuments({ isActive: true }),
      User.aggregate([
        { $lookup: { from: 'roles', localField: 'role', foreignField: '_id', as: 'role' } },
        { $unwind: '$role' },
        { $group: { _id: '$role.name', count: { $sum: 1 } } }
      ])
    ]);

    res.json({
      totalUsers,
      activeUsers,
      inactiveUsers: totalUsers - activeUsers,
      usersByRole: usersByRole.reduce((acc, item) => {
        acc[item._id] = item.count;
        return acc;
      }, {})
    });

  } catch (error) {
    console.error('User summary error:', error);
    res.status(500).json({ error: 'Server error fetching user summary' });
  }
});

// @route   GET /api/users/:id
// @desc    Get user by ID
// @access  Private (Own profile or Admin)
router.get('/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // Check if user is accessing own profile or is admin
    if (req.user._id.toString() !== id && req.user.role.name !== 'admin') {
      return res.status(403).json({ error: 'Access denied' });
    }

    const user = await User.findById(id).populate('role');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({ 
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        isActive: user.isActive,
        profile: user.profile,
        lastLogin: user.lastLogin,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt
      }
    });

  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({ error: 'Server error fetching user' });
  }
});

// @route   PUT /api/users/:id
// @desc    Update user (Admin only)
// @access  Private/Admin
router.put('/:id', authenticate, authorize('users', 'update'), async (req, res) => {
  try {
    const { error } = updateUserSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ 
        error: 'Validation Error',
        details: error.details.map(d => d.message)
      });
    }

    const { id } = req.params;
    const { name, email, role: roleName, isActive, profile } = req.body;

    const updateData = {};
    if (name) updateData.name = name.trim();
    if (email) updateData.email = email.toLowerCase();
    if (typeof isActive !== 'undefined') updateData.isActive = isActive;
    if (profile) updateData.profile = profile;

    // Handle role update
    if (roleName) {
      const role = await Role.findOne({ name: roleName });
      if (!role) {
        return res.status(400).json({ error: 'Invalid role specified' });
      }
      updateData.role = role._id;
    }

    // Prevent admin from deactivating themselves
    if (req.user._id.toString() === id && isActive === false) {
      return res.status(400).json({ 
        error: 'You cannot deactivate your own account' 
      });
    }

    const user = await User.findByIdAndUpdate(
      id,
      { $set: updateData },
      { new: true, runValidators: true }
    ).populate('role');

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({
      message: 'User updated successfully',
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        isActive: user.isActive,
        profile: user.profile,
        updatedAt: user.updatedAt
      }
    });

  } catch (error) {
    console.error('Update user error:', error);
    if (error.code === 11000) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    res.status(500).json({ error: 'Server error updating user' });
  }
});

// @route   PATCH /api/users/:id/status
// @desc    Toggle user active status
// @access  Private/Admin
router.patch('/:id/status', authenticate, authorize('users', 'update'), async (req, res) => {
  try {
    const { id } = req.params;

    // Prevent admin from changing their own status
    if (req.user._id.toString() === id) {
      return res.status(400).json({ 
        error: 'You cannot change your own account status' 
      });
    }

    const user = await User.findById(id).populate('role');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    user.isActive = !user.isActive;
    await user.save();

    res.json({
      message: `User ${user.isActive ? 'activated' : 'deactivated'} successfully`,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        isActive: user.isActive
      }
    });

  } catch (error) {
    console.error('Toggle status error:', error);
    res.status(500).json({ error: 'Server error updating user status' });
  }
});

// @route   DELETE /api/users/:id
// @desc    Delete user (Admin only)
// @access  Private/Admin
router.delete('/:id', authenticate, authorize('users', 'delete'), async (req, res) => {
  try {
    const { id } = req.params;

    // Don't allow admin to delete themselves
    if (req.user._id.toString() === id) {
      return res.status(400).json({ error: 'You cannot delete your own account' });
    }

    const user = await User.findById(id).populate('role');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Check if trying to delete the last admin
    if (user.role.name === 'admin') {
      const adminCount = await User.countDocuments({ 
        role: user.role._id, 
        isActive: true 
      });
      
      if (adminCount <= 1) {
        return res.status(400).json({ 
          error: 'Cannot delete the last active admin user' 
        });
      }
    }

    await User.findByIdAndDelete(id);

    res.json({ 
      message: 'User deleted successfully',
      deletedUser: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role.name
      }
    });

  } catch (error) {
    console.error('Delete user error:', error);
    res.status(500).json({ error: 'Server error deleting user' });
  }
});

// @route   POST /api/users/:id/reset-password
// @desc    Reset user password (Admin only)
// @access  Private/Admin
router.post('/:id/reset-password', authenticate, authorize('users', 'update'), async (req, res) => {
  try {
    const { id } = req.params;
    const { newPassword } = req.body;

    if (!newPassword || newPassword.length < 6) {
      return res.status(400).json({ 
        error: 'New password must be at least 6 characters long' 
      });
    }

    const user = await User.findById(id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    user.password = newPassword;
    await user.save();

    // Log the password reset for audit
    console.log(`Admin ${req.user.email} reset password for user ${user.email} at ${new Date()}`);

    res.json({ 
      message: 'Password reset successfully',
      user: {
        id: user._id,
        name: user.name,
        email: user.email
      }
    });

  } catch (error) {
    console.error('Reset password error:', error);
    res.status(500).json({ error: 'Server error resetting password' });
  }
});

// @route   GET /api/users/:id/activity
// @desc    Get user activity log
// @access  Private (Own profile or Admin)
router.get('/:id/activity', authenticate, async (req, res) => {
  try {
    const { id } = req.params;

    // Check if user is accessing own profile or is admin
    if (req.user._id.toString() !== id && req.user.role.name !== 'admin') {
      return res.status(403).json({ error: 'Access denied' });
    }

    const user = await User.findById(id).select('lastLogin createdAt updatedAt');
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // This is a basic activity log
    // In a real application, you'd have a separate Activity/Log model
    res.json({
      userId: id,
      activity: {
        lastLogin: user.lastLogin,
        accountCreated: user.createdAt,
        lastUpdated: user.updatedAt
      },
      message: 'For detailed activity logs, implement a separate audit system'
    });

  } catch (error) {
    console.error('Get user activity error:', error);
    res.status(500).json({ error: 'Server error fetching user activity' });
  }
});

module.exports = router;