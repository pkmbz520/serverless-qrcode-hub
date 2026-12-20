// 用户启停
async function toggleUserDisabled(userId){
  if(!confirm("确定切换该账号启用/禁用状态？")) return;
  const res = await fetch("/api/users/toggle-disabled",{
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({id:userId})
  });
  const d = await res.json();
  alert(d.error ? d.error : "操作成功");
  loadUserList();
}
// 删除用户 + 迁移二维码
async function delUser(userId){
  if(!confirm("确认删除该用户，该用户所有短链会转移给你？")) return;
  const res = await fetch("/api/user/delete",{
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({userId})
  });
  const d = await res.json();
  alert(d.msg || d.error);
  loadUserList();
}
// 删除注册码
async function delInvite(code){
  if(!confirm("确定删除这条注册码？")) return;
  const res = await fetch("/api/invite-code/delete",{
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({code})
  });
  const d = await res.json();
  alert(d.success ? "删除成功" : d.error);
  loadInviteCodes();
}
