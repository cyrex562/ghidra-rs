
void FUN_1400cc1b0(longlong param_1)

{
  longlong lVar1;
  longlong *plVar2;
  
  if ((*(byte *)(*(longlong *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    plVar2 = (longlong *)FUN_14000e330(param_1,0x18);
  }
  else {
    plVar2 = *(longlong **)(*(longlong *)(param_1 + 0x10) + 0x10);
  }
  if (plVar2 != (longlong *)0x0) {
    lVar1 = plVar2[1];
    plVar2[1] = lVar1 + 1;
    if (*plVar2 == 0) {
      *plVar2 = lVar1 + 1;
    }
  }
  return;
}

