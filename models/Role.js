const mongoose = require('mongoose');

const roleSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    unique: true,
    enum: ['admin', 'seller', 'customer', 'moderator']
  },
  permissions: [{
    resource: {
      type: String,
      required: true // products, orders, users, etc.
    },
    actions: [{
      type: String,
      enum: ['create', 'read', 'update', 'delete']
    }]
  }],
  description: String
}, {
  timestamps: true
});

module.exports = mongoose.model('Role', roleSchema);
