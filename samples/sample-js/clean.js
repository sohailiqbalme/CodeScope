// Clean file: no planted errors. Both functions are called from app.js. Provides add and greet as a clean control called from app.js.
/** Return the sum of the two numbers passed by app.js. */ export function add(a, b) {
  return a + b;
}
/** Return the greeting consumed by app.js for this name. */
export function greet(name) {
  return "Hello, " + name;
}
