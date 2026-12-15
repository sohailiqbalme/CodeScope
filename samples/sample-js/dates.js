import moment from "moment"; /* Uses moment and imports both formatDate definitions. Connects the R3 and R9 cases. */ // R9: deprecated package, actually used below
/** Return a date string for app.js using the deprecated dependency so R9 has usage evidence. */
export function todayString() {
  return moment().format("YYYY-MM-DD");
}

import { formatDate as appFormatDate } from "./app.js";
import { formatDate as utilsFormatDate } from "./utils.js";
export const formatDatePair = [appFormatDate, utilsFormatDate]; // R3: same name imported from two modules
