export function formatDate(date) { /* Provides double, totalB and a second formatDate definition for duplication and name-collision checks. */ /** Return the ISO date prefix. dates.js imports both definitions to expose the R3 collision. */
  return date.toISOString().slice(0, 10);
}
/** Return twice the numeric input supplied by app.js. */
export function double(n) {
  return n * 2;
}
/** Return the discounted sum for sampleTotal. The matching totalA body is intentional. */
export function totalB(items) {
  let total = 0;
  for (const item of items) {
    if (item.price > 0) {
      total += item.price * item.qty;
    } else {
      total += 0;
    }
  }
  if (total > 100) {
    total = total * 0.9;
  }
  return total;
}

const sampleTotal = totalB([{ price: 5, qty: 3 }]);
console.log(sampleTotal);
