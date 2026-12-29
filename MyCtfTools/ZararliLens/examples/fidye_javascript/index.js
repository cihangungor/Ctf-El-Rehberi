const fs=require("fs"),crypto=require("crypto");
const key=crypto.createHash("sha256").update("Safranbolu").digest(); const iv=Buffer.alloc(16,0);
for(const f of fs.readdirSync(".")) if(f.endsWith(".png")){ const c=crypto.createCipheriv("aes-256-cbc",key,iv); fs.writeFileSync(f+".enc",Buffer.concat([c.update(fs.readFileSync(f)),c.final()])); }