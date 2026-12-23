
void avgFinalize(long *param_1)

{
  double *pdVar1;
  double *pdVar2;
  double dVar3;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    pdVar1 = (double *)createAggContext(param_1,0);
  }
  else {
    pdVar1 = *(double **)(param_1[2] + 0x10);
  }
  if ((pdVar1 != (double *)0x0) && (0 < (long)pdVar1[2])) {
    pdVar2 = (double *)*param_1;
    dVar3 = *pdVar1 / (double)(ulong)pdVar1[2];
    if (((ulong)pdVar2[1] & 0x2400) == 0) {
      *(undefined2 *)(pdVar2 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar2);
    }
    if (!NAN(dVar3)) {
      *pdVar2 = dVar3;
      *(undefined2 *)(pdVar2 + 1) = 8;
    }
  }
  return;
}

