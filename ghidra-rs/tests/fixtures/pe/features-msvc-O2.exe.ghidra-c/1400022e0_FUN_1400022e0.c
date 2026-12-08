
double FUN_1400022e0(int param_1,double *param_2)

{
  int iVar1;
  double dVar2;
  
  iVar1 = 0;
  dVar2 = 0.0;
  if (3 < param_1) {
    do {
      iVar1 = iVar1 + 4;
      dVar2 = dVar2 + *param_2 + param_2[1] + param_2[2] + param_2[3];
      param_2 = param_2 + 4;
    } while (iVar1 < param_1 + -3);
  }
  for (; iVar1 < param_1; iVar1 = iVar1 + 1) {
    dVar2 = dVar2 + *param_2;
    param_2 = param_2 + 1;
  }
  return dVar2;
}

