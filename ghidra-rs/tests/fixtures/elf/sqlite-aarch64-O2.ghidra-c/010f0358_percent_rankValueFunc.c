
void percent_rankValueFunc(undefined8 *param_1)

{
  long *plVar1;
  double *pdVar2;
  double dVar3;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    plVar1 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar1 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar1 != (long *)0x0) {
    *plVar1 = plVar1[1];
    if (plVar1[2] < 2) {
      pdVar2 = (double *)*param_1;
      if (((ulong)pdVar2[1] & 0x2400) != 0) {
        vdbeMemClearExternAndSetNull(pdVar2);
      }
      *pdVar2 = 0.0;
    }
    else {
      pdVar2 = (double *)*param_1;
      dVar3 = (double)plVar1[1] / (double)(plVar1[2] - 1);
      if (((ulong)pdVar2[1] & 0x2400) == 0) {
        *(undefined2 *)(pdVar2 + 1) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull(pdVar2);
      }
      if (NAN(dVar3)) {
        return;
      }
      *pdVar2 = dVar3;
    }
    *(undefined2 *)(pdVar2 + 1) = 8;
  }
  return;
}

