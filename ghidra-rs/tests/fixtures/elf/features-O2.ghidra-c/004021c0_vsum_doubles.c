
double vsum_doubles(int param_1,long param_2)

{
  uint uVar1;
  double *pdVar2;
  int iVar3;
  double dVar4;
  
  if (param_1 < 1) {
    return 0.0;
  }
  iVar3 = 0;
  dVar4 = 0.0;
  do {
    while( true ) {
      uVar1 = *(uint *)(param_2 + 4);
      if (0xaf < uVar1) break;
      iVar3 = iVar3 + 1;
      *(uint *)(param_2 + 4) = uVar1 + 0x10;
      dVar4 = dVar4 + *(double *)((ulong)uVar1 + *(long *)(param_2 + 0x10));
      if (param_1 == iVar3) {
        return dVar4;
      }
    }
    pdVar2 = *(double **)(param_2 + 8);
    iVar3 = iVar3 + 1;
    *(double **)(param_2 + 8) = pdVar2 + 1;
    dVar4 = dVar4 + *pdVar2;
  } while (param_1 != iVar3);
  return dVar4;
}

