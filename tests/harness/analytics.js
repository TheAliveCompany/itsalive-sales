// Analytics Engine fixture binding.
// Implements: writeDataPoint({ blobs, doubles, indexes })
// Test-only: writes are captured in _points for assertions.

export function createAnalytics() {
  const points = [];
  return {
    writeDataPoint(point) {
      points.push(point);
    },
    _points: points,
  };
}
