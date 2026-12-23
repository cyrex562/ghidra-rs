
undefined1  [16] FUN_14001945c(double param_1,uint param_2)

{
  undefined1 auVar1 [16];
  uint uVar2;
  double dVar3;
  double dVar4;
  
  dVar4 = 1.0;
  if ((param_2 & 1) != 0) {
    dVar4 = param_1;
  }
  if (2 < param_2 + 1) {
    uVar2 = param_2;
    do {
      param_1 = param_1 * param_1;
      uVar2 = (int)uVar2 / 2;
      if ((uVar2 & 1) != 0) {
        dVar4 = dVar4 * param_1;
      }
    } while (2 < uVar2 + 1);
  }
  dVar3 = 1.0 / dVar4;
  if (-1 < (int)param_2) {
    dVar3 = dVar4;
  }
  auVar1._8_8_ = 0;
  auVar1._0_8_ = dVar3;
  return auVar1;
}

