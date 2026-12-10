
undefined1  [16] newton_sqrt(double param_1)

{
  undefined1 auVar1 [16];
  double dVar2;
  
  dVar2 = param_1 * 0.5;
  if (param_1 <= 1.0) {
    dVar2 = 1.0;
  }
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  dVar2 = (dVar2 + param_1 / dVar2) * 0.5;
  auVar1._0_8_ = (dVar2 + param_1 / dVar2) * 0.5;
  auVar1._8_8_ = 0;
  return auVar1;
}

