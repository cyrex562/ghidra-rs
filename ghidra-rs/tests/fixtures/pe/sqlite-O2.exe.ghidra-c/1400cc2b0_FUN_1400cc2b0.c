
void FUN_1400cc2b0(undefined8 *param_1)

{
  double dVar1;
  longlong *plVar2;
  double *pdVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar2 = (longlong *)FUN_14000e330((longlong)param_1,0x18);
  }
  else {
    plVar2 = *(longlong **)(param_1[2] + 0x10);
  }
  if (plVar2 != (longlong *)0x0) {
    *plVar2 = plVar2[1];
    if (plVar2[2] < 2) {
      pdVar3 = (double *)*param_1;
      if ((*(byte *)((longlong)pdVar3 + 9) & 0x24) != 0) {
        FUN_140032c20((longlong *)pdVar3);
      }
      *pdVar3 = 0.0;
    }
    else {
      dVar1 = (double)plVar2[1] / (double)(plVar2[2] + -1);
      pdVar3 = (double *)*param_1;
      if ((*(byte *)((longlong)pdVar3 + 9) & 0x24) == 0) {
        *(undefined2 *)(pdVar3 + 1) = 1;
      }
      else {
        FUN_140032c20((longlong *)pdVar3);
      }
      if (NAN(dVar1)) {
        return;
      }
      *pdVar3 = dVar1;
    }
    *(undefined2 *)(pdVar3 + 1) = 8;
  }
  return;
}

