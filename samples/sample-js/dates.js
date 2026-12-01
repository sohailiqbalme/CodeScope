import moment from "moment"; // R9: deprecated package, actually used below

export function todayString() {
  return moment().format("YYYY-MM-DD");
}
