
void FUN_1400287e0(longlong *param_1,undefined8 param_2,uint *param_3)

{
  int iVar1;
  uint local_14;
  
  iVar1 = (**(code **)(*param_1 + 0x10))(param_1,&local_14,4,param_2);
  if (iVar1 == 0) {
    *param_3 = local_14 >> 0x18 | (local_14 & 0xff0000) >> 8 | (local_14 & 0xff00) << 8 |
               local_14 << 0x18;
  }
  return;
}

