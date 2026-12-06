
double weighted(double *param_1,uint param_2)

{
  double *pdVar1;
  ulong uVar2;
  int iVar3;
  ulong uVar4;
  double dVar5;
  
  if ((int)param_2 < 1) {
    dVar5 = 0.0;
  }
  else {
    dVar5 = *param_1 * 0.5 + 0.0;
    if (param_2 != 1) {
      uVar4 = 1;
      do {
        iVar3 = (int)uVar4;
        uVar2 = uVar4 & 0xffffffff;
        pdVar1 = param_1 + uVar4;
        uVar4 = uVar4 + 1;
        dVar5 = dVar5 + *(double *)(weights + (long)(iVar3 + (int)(uVar2 / 5) * -5) * 8) * *pdVar1;
      } while (uVar4 != param_2);
      return dVar5;
    }
  }
  return dVar5;
}

