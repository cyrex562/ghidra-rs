
double FUN_14001bb30(double param_1,uint param_2)

{
  uint uVar1;
  double dVar2;
  
  dVar2 = param_1;
  if ((param_2 & 1) == 0) {
    dVar2 = 1.0;
  }
  if (2 < param_2 + 1) {
    uVar1 = param_2;
    do {
      uVar1 = (int)uVar1 / 2;
      param_1 = param_1 * param_1;
      if ((uVar1 & 1) != 0) {
        dVar2 = dVar2 * param_1;
      }
    } while (2 < uVar1 + 1);
  }
  if ((int)param_2 < 0) {
    return 1.0 / dVar2;
  }
  return dVar2;
}

