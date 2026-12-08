
int __cdecl
FUN_00402cf0(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  uint *puVar1;
  undefined4 uVar2;
  int local_c;
  
  uVar2 = 0;
  puVar1 = (uint *)FUN_00402c30();
  local_c = __stdio_common_vsprintf(*puVar1 | 2,puVar1[1],param_1,param_2,param_3,uVar2,param_4);
  if (local_c < 0) {
    local_c = -1;
  }
  return local_c;
}

