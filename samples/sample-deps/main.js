const moment = require("moment");
const _ = require("lodash");

const today = moment().format("YYYY-MM-DD");
const chunks = _.chunk([1, 2, 3, 4], 2);

console.log(today, chunks);
