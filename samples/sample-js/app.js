import path from "path"; // planted: unused import (Biome-fixable)
import { double } from "./utils.js";
import { todayString } from "./dates.js";
import { add, greet } from "./clean.js";

const unusedVar = 123; // planted: unused variable (Biome-fixable)

export function formatDate(date) {
  return date.toISOString().slice(0, 10);
}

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
