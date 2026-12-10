// QR-kod (ISO/IEC 18004), byte-läge, felkorrigering M. Ger en matris av booleaner.
const QR=(()=>{
  const EXP=new Uint8Array(512),LOG=new Uint8Array(256);
  for(let i=0,x=1;i<255;i++){EXP[i]=x;LOG[x]=i;x<<=1;if(x&256)x^=0x11D}
  for(let i=255;i<512;i++)EXP[i]=EXP[i-255];
  const mul=(a,b)=>a&&b?EXP[LOG[a]+LOG[b]]:0;
  const ECC=[-1,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28];
  const BLK=[-1,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49];
  function rsRem(data,deg){
    let g=[1];for(let i=0;i<deg;i++){const q=new Array(g.length+1).fill(0);for(let j=0;j<g.length;j++){q[j]^=g[j];q[j+1]^=mul(g[j],EXP[i])}g=q}
    const r=new Array(deg).fill(0);
    for(const b of data){const f=b^r.shift();r.push(0);for(let i=0;i<deg;i++)r[i]^=mul(g[i+1],f)}
    return r;
  }
  const rawModules=v=>{let r=(16*v+128)*v+64;if(v>=2){const n=Math.floor(v/7)+2;r-=(25*n-10)*n-55;if(v>=7)r-=36}return r};
  const dataCodewords=v=>Math.floor(rawModules(v)/8)-ECC[v]*BLK[v];
  function alignPos(v){if(v===1)return[];const n=Math.floor(v/7)+2,step=Math.floor((v*8+n*3+5)/(n*4-4))*2,r=[6];for(let p=v*4+10;r.length<n;p-=step)r.splice(1,0,p);return r}
  return function(text){
    const bytes=Array.from(new TextEncoder().encode(text));
    let v=1;for(;v<=40;v++){const cc=v<10?8:16;if(4+cc+bytes.length*8<=dataCodewords(v)*8)break}
    if(v>40)throw new Error("För lång text för en QR-kod");
    const cc=v<10?8:16,bits=[];
    const put=(val,len)=>{for(let i=len-1;i>=0;i--)bits.push((val>>>i)&1)};
    put(4,4);put(bytes.length,cc);for(const b of bytes)put(b,8);
    const cap=dataCodewords(v)*8;
    put(0,Math.min(4,cap-bits.length));put(0,(8-bits.length%8)%8);
    for(let p=0xEC;bits.length<cap;p^=0xEC^0x11)put(p,8);
    const data=[];for(let i=0;i<bits.length;i+=8){let x=0;for(let j=0;j<8;j++)x=x<<1|bits[i+j];data.push(x)}
    // Block och felkorrigering, sedan sammanflätning.
    const nb=BLK[v],ecl=ECC[v],raw=Math.floor(rawModules(v)/8),nShort=nb-raw%nb,shortLen=Math.floor(raw/nb)-ecl;
    const dBlocks=[],eBlocks=[];
    for(let i=0,k=0;i<nb;i++){const len=shortLen+(i<nShort?0:1);const d=data.slice(k,k+len);k+=len;dBlocks.push(d);eBlocks.push(rsRem(d,ecl))}
    const all=[];
    for(let i=0;i<=shortLen;i++)for(const d of dBlocks)if(i<d.length)all.push(d[i]);
    for(let i=0;i<ecl;i++)for(const e of eBlocks)all.push(e[i]);
    // Matris.
    const n=v*4+17,M=Array.from({length:n},()=>new Array(n).fill(false)),F=Array.from({length:n},()=>new Array(n).fill(false));
    const set=(x,y,d)=>{M[y][x]=d;F[y][x]=true};
    for(let i=0;i<n;i++){set(6,i,i%2===0);set(i,6,i%2===0)}
    for(const [cx,cy] of [[3,3],[n-4,3],[3,n-4]])for(let dy=-4;dy<=4;dy++)for(let dx=-4;dx<=4;dx++){const x=cx+dx,y=cy+dy;if(x>=0&&x<n&&y>=0&&y<n){const d=Math.max(Math.abs(dx),Math.abs(dy));set(x,y,d!==2&&d!==4)}}
    const ap=alignPos(v),na=ap.length;
    for(let i=0;i<na;i++)for(let j=0;j<na;j++){if((i===0&&j===0)||(i===0&&j===na-1)||(i===na-1&&j===0))continue;for(let dy=-2;dy<=2;dy++)for(let dx=-2;dx<=2;dx++)set(ap[i]+dx,ap[j]+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1)}
    const fmt=mask=>{const d=(0<<3)|mask;let r=d;for(let i=0;i<10;i++)r=(r<<1)^((r>>>9)*0x537);const b=((d<<10)|r)^0x5412,g=i=>((b>>>i)&1)===1;
      for(let i=0;i<=5;i++)set(8,i,g(i));set(8,7,g(6));set(8,8,g(7));set(7,8,g(8));for(let i=9;i<15;i++)set(14-i,8,g(i));
      for(let i=0;i<8;i++)set(n-1-i,8,g(i));for(let i=8;i<15;i++)set(8,n-15+i,g(i));set(8,n-8,true)};
    fmt(0);
    if(v>=7){let r=v;for(let i=0;i<12;i++)r=(r<<1)^((r>>>11)*0x1F25);const b=(v<<12)|r;for(let i=0;i<18;i++){const bit=((b>>>i)&1)===1,a=n-11+i%3,c=Math.floor(i/3);set(a,c,bit);set(c,a,bit)}}
    let i=0;
    for(let right=n-1;right>=1;right-=2){if(right===6)right=5;
      for(let vert=0;vert<n;vert++)for(let j=0;j<2;j++){const x=right-j,up=((right+1)&2)===0,y=up?n-1-vert:vert;
        if(!F[y][x]&&i<all.length*8){M[y][x]=((all[i>>>3]>>>(7-(i&7)))&1)===1;i++}}}
    const maskFn=[(x,y)=>(x+y)%2===0,(x,y)=>y%2===0,(x,y)=>x%3===0,(x,y)=>(x+y)%3===0,(x,y)=>(Math.floor(x/3)+Math.floor(y/2))%2===0,(x,y)=>x*y%2+x*y%3===0,(x,y)=>(x*y%2+x*y%3)%2===0,(x,y)=>((x+y)%2+x*y%3)%2===0];
    const apply=m=>{for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(!F[y][x]&&maskFn[m](x,y))M[y][x]=!M[y][x]};
    const penalty=()=>{let p=0;const line=g=>{let s="";for(let k=0;k<n;k++)s+=g(k)?"1":"0";return s};
      for(let a=0;a<n;a++)for(const s of [line(k=>M[a][k]),line(k=>M[k][a])]){
        for(const run of s.match(/0+|1+/g))if(run.length>=5)p+=run.length-2;
        const pad="0000"+s+"0000";for(const pat of ["10111010000","00001011101"]){let k=pad.indexOf(pat);while(k>=0){p+=40;k=pad.indexOf(pat,k+1)}}}
      for(let y=0;y<n-1;y++)for(let x=0;x<n-1;x++){const c=M[y][x];if(c===M[y][x+1]&&c===M[y+1][x]&&c===M[y+1][x+1])p+=3}
      let dark=0;for(const r of M)for(const c of r)if(c)dark++;
      return p+(Math.ceil(Math.abs(dark*20-n*n*10)/(n*n))-1)*10};
    let best=0,bestP=Infinity;
    for(let m=0;m<8;m++){apply(m);fmt(m);const p=penalty();if(p<bestP){bestP=p;best=m}apply(m)}
    apply(best);fmt(best);
    return M;
  };
})();
// Ritar QR-koden som SVG (alltid svart på vitt, med tyst zon).
function qrSVG(text,px){
  const M=QR(text),n=M.length,q=4,s=n+q*2;let d="";
  for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(M[y][x])d+="M"+(x+q)+" "+(y+q)+"h1v1h-1z";
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+s+" "+s+'" width="'+px+'" height="'+px+'" shape-rendering="crispEdges" role="img" aria-label="QR-kod för autentiseringsappen"><rect width="'+s+'" height="'+s+'" fill="#fff"/><path d="'+d+'" fill="#000"/></svg>';
}
