export function formatDate(date) {
  return date.toISOString().slice(0, 10);
}

export function double(n) {
  return n * 2;
}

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
