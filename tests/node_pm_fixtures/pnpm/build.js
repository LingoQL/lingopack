const fs = require('fs'); fs.mkdirSync('out', {recursive:true}); fs.writeFileSync('out/build.txt','built'); console.log('built');
