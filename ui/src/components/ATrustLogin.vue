<script setup>
import {ref, onMounted} from 'vue';
const props = defineProps({credential:Object, api:Function});
const emit = defineEmits(['close','verified','setup']);
const picture=ref(null), answer=ref(''), pending=ref(false), error=ref('');
const path='/atrust/'+props.credential.id;
async function refresh(){
 if(pending.value)return;
 picture.value=null; pending.value=true; error.value='';answer.value='';
 try { picture.value=await props.api(path+'/challenge','POST',{}); }
 catch(e){error.value=e.message}
 finally{pending.value=false}
}
async function verify(){
 if(!picture.value||!answer.value.trim()||pending.value)return;
 pending.value=true;error.value='';
 const payload={challenge_id:picture.value.challenge_id,answer:answer.value.trim()};
 answer.value='';picture.value=null;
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
    <strong>{{credential.name}}</strong><small>{{credential.summary.base_url}}</small>
    <template v-if="!credential.summary.username">
     <p class="hint">首次使用请先加密保存 aTrust 管理账号和密码，之后在此输入图形验证码即可。</p>
     <div class="form-actions"><button type="button" class="primary" @click="emit('setup')">编辑凭据</button></div>
    </template>
    <template v-else>
     <p class="hint">使用 {{credential.summary.username}} 登录，授权仅限当前会话，最长 10 分钟。授权后仍需核对应用并确认部署。</p>
     <p v-if="error" class="error" role="alert">{{error}}</p>
     <div style="display:flex;align-items:center;gap:12px;margin:16px 0">
      <img v-if="picture" :src="picture.image" alt="aTrust 图形验证码" style="max-width:60%;max-height:96px">
      <button type="button" :disabled="pending" @click="refresh">{{pending?'请稍候…':picture?'换一张':'重新获取验证码'}}</button>
     </div>
     <label>图形验证码<input v-model="answer" autofocus autocomplete="off" spellcheck="false" maxlength="32" required placeholder="请按图输入，2 分钟内提交"></label>
     <div class="form-actions"><button type="button" :disabled="pending" @click="emit('close')">取消</button><button class="primary" :disabled="pending||!answer.trim()||!picture">验证并继续</button></div>
    </template>
   </form>
  </section>
 </div>
</template>
