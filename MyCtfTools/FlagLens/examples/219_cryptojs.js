// npm install crypto-js
const CryptoJS = require("crypto-js");
const parola = "Kutuphane!42";
const kutu = "U2FsdGVkX1+hssPU5fYHGOpeZhPqSvrXKN1G5kXP5k88sO+6Ptl0eu1MKC61kPjr";
function kilitAc(girilen) {
  if (girilen !== parola) return "olmadi";
  return "kutu acildi ama icindekini gostermiyorum";
}
console.log(kilitAc(process.argv[2]));
