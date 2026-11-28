const app = require('./app');

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`RideShare running on http://localhost:${port}`);
});
