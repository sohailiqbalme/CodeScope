const moment = require("moment"); /* Uses moment and lodash from package.json so dependency checks see real call sites. */
const _ = require("lodash");

const today = moment().format("YYYY-MM-DD");
const chunks = _.chunk([1, 2, 3, 4], 2);

console.log(today, chunks);
