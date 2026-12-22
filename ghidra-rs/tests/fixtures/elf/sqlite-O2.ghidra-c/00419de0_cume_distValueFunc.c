
void cume_distValueFunc(long *param_1)

{
  double *pdVar1;
  long lVar2;
  double dVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar2 = createAggContext(param_1,0);
  }
  else {
    lVar2 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar2 != 0) {
    pdVar1 = (double *)*param_1;
    dVar3 = (double)*(long *)(lVar2 + 8) / (double)*(long *)(lVar2 + 0x10);
    if ((*(byte *)((long)pdVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar1 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar1);
    }
    if (((~(ulong)dVar3 & 0x7ff0000000000000) != 0) || (((ulong)dVar3 & 0xfffffffffffff) == 0)) {
      *pdVar1 = dVar3;
      *(undefined2 *)(pdVar1 + 1) = 8;
    }
  }
  return;
}

