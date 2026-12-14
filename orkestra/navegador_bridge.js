// Runs only inside the isolated campus page. The server supplies the nonce.
(()=>{
 const script=document.currentScript,key=script.dataset.channel
 document.documentElement.setAttribute('data-orkestra-ready','true')
 let activeForm=null
 const post=(action,body={})=>parent.postMessage({kind:'orkestra-campus',key,action,body},'*')
 function feedback(message){
  let box=document.getElementById('orkestra-form-status')
  if(!box){
   box=document.createElement('p');box.id='orkestra-form-status';box.setAttribute('role','status')
   box.style.cssText='padding:12px;background:#e7f5ef;color:#173e31;border:1px solid #8cb9a7;border-radius:8px;font:15px system-ui'
  }
  return {show(form){form.prepend(box);box.textContent=message}}
 }
 function submit(form){
  activeForm=form
  const action=form.dataset.orkAction
  if(action==='logout'){feedback('Cerrando sesión…').show(form);post('logout');return}
  if(action!=='login')return
  const username=form.elements.namedItem('username'),password=form.elements.namedItem('password')
  if(!username||!password){feedback('No se encontró el formulario de acceso. Usa los campos superiores.').show(form);return}
  if(!username.value.trim()||!password.value){
   feedback('Completa el usuario y la contraseña de demostración.').show(form)
   ;(!username.value.trim()?username:password).focus();return
  }
  const body={username:username.value.trim(),password:password.value}
  password.value='';feedback('Iniciando sesión en el Portal…').show(form);post('login',body)
 }
 document.addEventListener('click',event=>{
  const element=event.target.nodeType===1?event.target:event.target.parentElement
  const link=element.closest('a[data-ork-target]')
  if(link){event.preventDefault();post('fetch',{target:link.dataset.orkTarget});return}
  const button=element.closest('button[type=submit]'),form=button?.closest('form[data-ork-action]')
  if(form){event.preventDefault();submit(form)}
  else if(element.closest('label,input,summary'))post('touch')
 },true)
 document.addEventListener('submit',event=>{event.preventDefault();submit(event.target)},true)
 document.addEventListener('keydown',event=>{
  if(event.key==='Enter'&&event.target.matches('input')){
   const form=event.target.closest('form[data-ork-action]')
   if(form){event.preventDefault();submit(form)}
  }
 })
 window.addEventListener('message',event=>{
  const data=event.data
  if(event.source!==parent||!data||data.kind!=='orkestra-notice'||data.key!==key||typeof data.message!=='string')return
  const form=activeForm||document.querySelector('form[data-ork-action]')
  if(form)feedback(data.message).show(form)
 })
})()
