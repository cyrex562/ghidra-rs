
void FUN_1400cc050(longlong param_1)

{
  longlong *plVar1;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar1 = (longlong *)FUN_14000e330(param_1,8);
  }
  else {
    plVar1 = *(longlong **)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  if (plVar1 != (longlong *)0x0) {
    *plVar1 = *plVar1 + 1;
  }
  return;
}

