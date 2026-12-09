
void __cdecl FUN_00401140(undefined4 param_1,undefined1 param_2)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined1 *puVar4;
  
  uVar1 = __acrt_iob_func(1);
  puVar4 = &param_2;
  uVar3 = 0;
  puVar2 = (undefined4 *)FUN_00401000();
  __stdio_common_vfprintf(*puVar2,puVar2[1],uVar1,param_1,uVar3,puVar4);
  return;
}

