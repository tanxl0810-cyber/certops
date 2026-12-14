<script setup>
import {ref, onMounted, onUnmounted} from 'vue';
const props = defineProps({credential:Object, api:Function});
const emit = defineEmits(['close','verified','setup']);
const picture=ref(null), points=ref([]), seconds=ref(0), pending=ref(false), error=ref('');
const path='/atrust/'+props.credential.id;
let timer;
function selectPoint(event){
 if(pending.value||!seconds.value||points.value.length>=3)return;
 const rect=event.currentTarget.getBoundingClientRect();
 const x=Math.floor((event.clientX-rect.left)*272/rect.width);
 const y=Math.floor((event.clientY-rect.top)*192/rect.height);
 if(x>=0&&x<272&&y>=0&&y<160)points.value.push([x,y]);
}
function countdown(){
 const end=Date.now()+60000;
 seconds.value=60;
 clearInterval(timer);
 timer=setInterval(()=>{
  seconds.value=Math.max(0,Math.ceil((end-Date.now())/1000));
  if(!seconds.value){clearInterval(timer);points.value=[]}
 },250);
}
onUnmounted(()=>clearInterval(timer));
async function refresh(){
 if(pending.value)return;
 clearInterval(timer);seconds.value=0;picture.value=null;pending.value=true;error.value='';points.value=[];
 try { picture.value=await props.api(path+'/challenge','POST',{});countdown(); }
 catch(e){error.value=e.message}
 finally{pending.value=false}
}
async function verify(){
 if(!picture.value||points.value.length!==3||!seconds.value||pending.value)return;
 pending.value=true;error.value='';
 const payload={challenge_id:picture.value.challenge_id,answer:points.value};
 clearInterval(timer);points.value=[];picture.value=null;
 try{const result=await props.api(path+'/authorize','POST',payload);emit('verified',result)}
 catch(e){error.value=e.message}
 finally{pending.value=false}
}
onMounted(()=>{if(props.credential.summary.username)refresh()});
</script>
<template>
 <div class="modal-backdrop" style="z-index:1000">
  <section class="modal" role="dialog" aria-modal="true" aria-label="aTrust 验证码授权" style="max-width:460px">
   <header><h2>aTrust 验证码授权</h2><button class="close" :disabled="pending" @click="emit('close')" aria-label="关闭">×</button></header>
   <form class="modal-body" @submit.prevent="verify">
    <strong>{{credential.name}}</strong><small style="display:block">{{credential.summary.base_url}}</small>
    <template v-if="!credential.summary.username">
     <p class="hint">首次使用请先加密保存 aTrust 管理账号和密码，之后在此输入图形验证码即可。</p>
     <div class="form-actions"><button type="button" class="primary" @click="emit('setup')">编辑凭据</button></div>
    </template>
    <template v-else>
     <p class="hint">使用 {{credential.summary.username}} 登录，授权仅限当前会话，最长 10 分钟。授权后仍需核对应用并确认部署。</p>
     <p v-if="error" class="error" role="alert">{{error}}</p>
     <p v-if="picture" style="margin:14px 0 8px"><strong>按图片底部提示，依次点选三个汉字</strong></p>
     <div v-if="picture" class="challenge-image">
      <img :src="picture.image" alt="aTrust 点选验证码，按底部提示依次点选三个字" draggable="false" @click="selectPoint">
      <span v-for="([x,y],i) in points" :key="i" class="pin" :style="{left:x/272*100+'%',top:y/192*100+'%'}">{{i+1}}</span>
     </div>
     <div class="challenge-controls">
      <small v-if="picture" aria-live="polite">{{seconds?'已选 '+points.length+'/3 · '+seconds+' 秒':'已过期，请换一张'}}</small>
      <button type="button" v-if="picture" :disabled="!points.length" @click="points.pop()">撤销</button>
      <button type="button" v-if="picture" :disabled="!points.length" @click="points=[]">重选</button>
      <button type="button" :disabled="pending" @click="refresh">{{pending?'请稍候…':picture?'换一张':'重新获取验证码'}}</button>
     </div>
     <div class="form-actions"><button type="button" :disabled="pending" @click="emit('close')">取消</button><button class="primary" :disabled="pending||points.length!==3||!seconds||!picture">验证并继续</button></div>
    </template>
   </form>
  </section>
 </div>
</template>

<style scoped>
.challenge-image{position:relative;width:100%;max-width:408px;margin:auto;user-select:none}
.challenge-image img{width:100%;height:auto;display:block;cursor:crosshair;touch-action:manipulation}
.pin{position:absolute;pointer-events:none;transform:translate(-50%,-50%);border-radius:50%;border:2px solid #fff;background:#087b70;color:white;font:bold 14px/23px sans-serif;width:27px;height:27px;text-align:center;box-shadow:0 1px 5px #0006}
.challenge-controls{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:10px}
.challenge-controls small{margin-right:auto}
.challenge-controls button{padding:6px 10px}
</style>
