
void totalFinalize(long *param_1)

{
  double *pdVar1;
  double dVar2;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    pdVar1 = (double *)createAggContext(param_1,0);
  }
  else {
    pdVar1 = *(double **)(param_1[2] + 0x10);
  }
  if (pdVar1 == (double *)0x0) {
    dVar2 = 0.0;
  }
  else {
    dVar2 = *pdVar1;
  }
  pdVar1 = (double *)*param_1;
  if (((ulong)pdVar1[1] & 0x2400) == 0) {
    *(undefined2 *)(pdVar1 + 1) = 1;
  }
  else {
    vdbeMemClearExternAndSetNull(pdVar1);
  }
  if (!NAN(dVar2)) {
    *pdVar1 = dVar2;
    *(undefined2 *)(pdVar1 + 1) = 8;
  }
  return;
}

