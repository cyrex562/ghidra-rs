
void FUN_1400cc130(undefined8 *param_1)

{
  longlong *plVar1;
  longlong lVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar1 = (longlong *)FUN_14000e330((longlong)param_1,0x18);
  }
  else {
    plVar1 = *(longlong **)(param_1[2] + 0x10);
  }
  if (plVar1 != (longlong *)0x0) {
    lVar2 = *plVar1;
    if (plVar1[1] != 0) {
      lVar2 = lVar2 + 1;
      *plVar1 = lVar2;
      plVar1[1] = 0;
    }
    plVar1 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar1 + 9) & 0x24) != 0) {
      FUN_140034420(plVar1,lVar2);
      return;
    }
    *plVar1 = lVar2;
    *(undefined2 *)(plVar1 + 1) = 4;
  }
  return;
}

