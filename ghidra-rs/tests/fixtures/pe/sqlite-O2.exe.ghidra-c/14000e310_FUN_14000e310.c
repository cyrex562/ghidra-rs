
longlong FUN_14000e310(longlong param_1,uint param_2)

{
  longlong lVar1;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar1 = FUN_14000e330(param_1,param_2);
    return lVar1;
  }
  return *(longlong *)(*(longlong *)(param_1 + 0x10) + 0x10);
}

