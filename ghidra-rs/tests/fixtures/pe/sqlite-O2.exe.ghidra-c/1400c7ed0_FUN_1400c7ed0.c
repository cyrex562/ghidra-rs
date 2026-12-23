
void FUN_1400c7ed0(longlong param_1,int param_2,longlong *param_3)

{
  longlong *plVar1;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar1 = (longlong *)FUN_14000e330(param_1,8);
  }
  else {
    plVar1 = *(longlong **)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  if (((param_2 == 0) ||
      ((0x5555555555555555U >> ((ulonglong)*(uint *)(*param_3 + 8) & 0x3f) & 1) != 0)) &&
     (plVar1 != (longlong *)0x0)) {
    *plVar1 = *plVar1 + -1;
  }
  return;
}

