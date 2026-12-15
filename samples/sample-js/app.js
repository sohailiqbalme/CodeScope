import path from "path"; /* Calls helpers from the JS fixture and includes deliberate R1 and R10 cases. Its totalA block mirrors utils.js for jscpd. */ // planted: unused import (Biome-fixable)
import { double } from "./utils.js";
import { todayString } from "./dates.js";
import { add, greet } from "./clean.js";

const unusedVar = 123; // planted: unused variable (Biome-fixable)
/** Return the ISO date prefix. dates.js imports both definitions to expose the R3 collision. */
export function formatDate(date) {
  return date.toISOString().slice(0, 10);
}
/** Return the discounted sum for the sample cart. Keep the body aligned with totalB for duplication analysis. */
function totalA(items) {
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

const user = formatDate(new Date());
const doubled = double(4);
const today = todayString();
const sum = add(2, 3);
const hello = greet("Sara");
const cartTotal = totalA([{ price: 10, qty: 2 }]);
const data = fetch("https://api.acme-corp.com/v1/users"); // R10: old /v1/ API URL
const helper = missingHelper(); // R1: defined nowhere in the project

console.log(user, doubled, today, sum, hello, cartTotal, data, helper);
