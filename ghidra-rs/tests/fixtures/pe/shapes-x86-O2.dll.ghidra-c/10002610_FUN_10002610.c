
void __cdecl FUN_10002610(undefined4 param_1,undefined1 param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 *puVar3;
  undefined4 uVar4;
  
  puVar3 = (undefined4 *)FUN_10035f10();
  uVar1 = *puVar3;
  uVar2 = puVar3[1];
  uVar4 = __acrt_iob_func(1);
  __stdio_common_vfprintf(uVar1,uVar2,uVar4,param_1,0,&param_2);
  return;
}

