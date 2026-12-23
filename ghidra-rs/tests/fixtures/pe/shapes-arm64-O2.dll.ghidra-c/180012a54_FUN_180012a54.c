
undefined1  [16] FUN_180012a54(double param_1,double param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  bool bVar3;
  double dVar4;
  
  dVar4 = param_2;
  if (!NAN(param_1)) {
    if (NAN(param_2)) {
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_1;
      return auVar2;
    }
    if ((longlong)((ulonglong)param_2 ^ (ulonglong)param_1) < 0) {
      bVar3 = (longlong)param_1 < 0;
    }
    else {
      bVar3 = param_1 < param_2;
    }
    dVar4 = param_1;
    if (!bVar3) {
      dVar4 = param_2;
    }
  }
  auVar1._8_8_ = 0;
  auVar1._0_8_ = dVar4;
  return auVar1;
}

