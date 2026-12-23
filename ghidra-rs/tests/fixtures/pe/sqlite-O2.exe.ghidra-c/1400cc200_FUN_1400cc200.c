
void FUN_1400cc200(undefined8 *param_1)

{
  longlong *plVar1;
  longlong *plVar2;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar2 = (longlong *)FUN_14000e330((longlong)param_1,0x18);
  }
  else {
    plVar2 = *(longlong **)(param_1[2] + 0x10);
  }
  if (plVar2 != (longlong *)0x0) {
    plVar1 = (longlong *)*param_1;
    if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
      *plVar1 = *plVar2;
      *(undefined2 *)(plVar1 + 1) = 4;
    }
    else {
      FUN_140034420(plVar1,*plVar2);
    }
    *plVar2 = 0;
  }
  return;
}

