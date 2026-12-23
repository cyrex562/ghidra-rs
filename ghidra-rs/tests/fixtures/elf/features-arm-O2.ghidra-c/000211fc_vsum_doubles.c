
undefined4 vsum_doubles(int param_1,double *param_2)

{
  double *pdVar1;
  double dVar2;
  
  if (param_1 < 1) {
    return 0;
  }
  dVar2 = 0.0;
  do {
    param_1 = param_1 + -1;
    pdVar1 = (double *)((int)param_2 + 7U & 0xfffffff8);
    param_2 = pdVar1 + 1;
    dVar2 = dVar2 + *pdVar1;
  } while (param_1 != 0);
  return SUB84(dVar2,0);
}

