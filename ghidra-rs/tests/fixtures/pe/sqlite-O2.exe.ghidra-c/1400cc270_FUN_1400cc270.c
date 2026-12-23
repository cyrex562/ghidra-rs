
void FUN_1400cc270(longlong param_1)

{
  longlong lVar1;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar1 = FUN_14000e330(param_1,0x18);
  }
  else {
    lVar1 = *(longlong *)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  if (lVar1 != 0) {
    *(longlong *)(lVar1 + 0x10) = *(longlong *)(lVar1 + 0x10) + 1;
  }
  return;
}

