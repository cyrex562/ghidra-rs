
void FUN_00401b74(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 local_c;
  undefined4 uStack_8;
  undefined4 uStack_4;
  
  local_c = param_2;
  uStack_8 = param_3;
  uStack_4 = param_4;
  puVar1 = (undefined4 *)FUN_0042b72c();
  uVar3 = *puVar1;
  uVar4 = puVar1[1];
  uVar2 = __acrt_iob_func(1);
  __stdio_common_vfprintf(uVar3,uVar4,uVar2,param_1,0,&local_c);
  return;
}

