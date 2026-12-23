
void FUN_1400cc3e0(undefined8 *param_1)

{
  double *pdVar1;
  double dVar2;
  longlong lVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar3 = FUN_14000e330((longlong)param_1,0);
  }
  else {
    lVar3 = *(longlong *)(param_1[2] + 0x10);
  }
  if (lVar3 != 0) {
    dVar2 = (double)*(longlong *)(lVar3 + 8) / (double)*(longlong *)(lVar3 + 0x10);
    pdVar1 = (double *)*param_1;
    if ((*(byte *)((longlong)pdVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar1 + 1) = 1;
    }
    else {
      FUN_140032c20((longlong *)pdVar1);
    }
    if (!NAN(dVar2)) {
      *pdVar1 = dVar2;
      *(undefined2 *)(pdVar1 + 1) = 8;
    }
  }
  return;
}

