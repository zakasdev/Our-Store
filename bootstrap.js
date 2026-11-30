(()=>{
  const files=location.protocol==='file:'?['local-app.js']:['store.js','admin.js'];
  let index=0;
  const loadNext=()=>{
    if(index>=files.length)return;
    const script=document.createElement('script');
    script.src=files[index++];
    script.async=false;
    script.onload=loadNext;
    script.onerror=()=>console.error(`تعذر تحميل ${script.src}`);
    document.body.appendChild(script);
  };
  loadNext();
})();
