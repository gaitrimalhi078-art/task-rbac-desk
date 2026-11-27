const express = require('express');
const path = require('path');
const deskRoutes = require('./routes/deskRoutes');

const app = express();
const PORT = process.env.PORT || 4000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api/v1', deskRoutes);

app.listen(PORT, () => {
  console.log(`Desk server running at http://localhost:${PORT}`);
});