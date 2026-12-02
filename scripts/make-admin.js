require('dotenv').config();
const mongoose = require('mongoose');
const User = require('../models/User');

async function main() {
  const identifier = process.argv[2];
  if (!identifier) {
    console.error('Usage: npm run make-admin <username_or_email>');
    process.exit(1);
  }
  const uri = process.env.MONGODB_URI;
  if (!uri) {
    console.error('MONGODB_URI is missing in .env');
    process.exit(1);
  }

  await mongoose.connect(uri);
  const lower = identifier.trim().toLowerCase();
  const filter = lower.includes('@') ? { emailLower: lower } : { usernameLower: lower };
  const user = await User.findOneAndUpdate(filter, { $set: { role: 'admin' } }, { new: true });

  if (!user) {
    console.error(`No user found matching "${identifier}".`);
    await mongoose.disconnect();
    process.exit(1);
  }

  console.log(`Promoted @${user.username} (${user.email}) to admin.`);
  await mongoose.disconnect();
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
