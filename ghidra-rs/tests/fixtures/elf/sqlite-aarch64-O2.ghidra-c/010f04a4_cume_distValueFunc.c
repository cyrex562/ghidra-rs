
void cume_distValueFunc(long *param_1)

{
  long lVar1;
  double *pdVar2;
  double dVar3;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    lVar1 = createAggContext(param_1,0);
  }
  else {
    lVar1 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar1 != 0) {
    pdVar2 = (double *)*param_1;
    dVar3 = (double)*(long *)(lVar1 + 8) / (double)*(long *)(lVar1 + 0x10);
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

