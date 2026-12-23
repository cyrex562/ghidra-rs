
void FUN_004013a0(undefined4 param_1)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 local_c;
  
  local_c = param_1;
  puVar1 = (undefined4 *)FUN_0042bebc();
  uVar3 = *puVar1;
  uVar4 = puVar1[1];
  uVar2 = __acrt_iob_func(1);
  __stdio_common_vfprintf(uVar3,uVar4,uVar2,"%s=%d\n",0,&local_c);
  return;
}

