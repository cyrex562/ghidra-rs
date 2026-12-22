
void avgFinalize(long *param_1)

{
  double *pdVar1;
  double *pdVar2;
  double dVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    pdVar2 = (double *)createAggContext(param_1,0);
  }
  else {
    pdVar2 = *(double **)(param_1[2] + 0x10);
  }
  if ((pdVar2 != (double *)0x0) && (0 < (long)pdVar2[2])) {
    pdVar1 = (double *)*param_1;
    dVar3 = *pdVar2 / (double)(long)pdVar2[2];
    if ((*(byte *)((long)pdVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar1 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar1);
    }
    if (((~(ulong)dVar3 & 0x7ff0000000000000) != 0) || (((ulong)dVar3 & 0xfffffffffffff) == 0)) {
      *pdVar1 = dVar3;
      *(undefined2 *)(pdVar1 + 1) = 8;
      return;
    }
  }
  return;
}

