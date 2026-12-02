require('dotenv').config();
const mongoose = require('mongoose');
const { ensureSeedAdmin } = require('../utils/seedAdmin');

async function main() {
  const uri = process.env.MONGODB_URI;
  if (!uri) {
    console.error('MONGODB_URI is missing in .env');
    process.exit(1);
  }

  await mongoose.connect(uri);
  const { adminUser, seededCounts } = await ensureSeedAdmin({ seedAnalytics: true });
  console.log(
    `Admin ready: @${adminUser.username} (${adminUser.email}) [role=${adminUser.role}]`
  );
  console.log('Seeded analytics counts:', seededCounts);
  await mongoose.disconnect();
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
