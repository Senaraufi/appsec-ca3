function estimateFare(pickup, dropoff) {
  const distanceKm = 2 + ((pickup.length * 7 + dropoff.length * 13) % 25);
  return Math.round((3.5 + distanceKm * 1.2) * 100) / 100;
}

module.exports = { estimateFare };
