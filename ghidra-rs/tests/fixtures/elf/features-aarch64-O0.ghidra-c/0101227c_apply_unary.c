
undefined1  [16] apply_unary(double param_1,code *param_2)

{
  double dVar1;
  double dVar2;
  undefined1 auVar3 [16];
  
  dVar1 = (double)(*param_2)(param_1);
  dVar2 = (double)(*param_2)(param_1 * 2.0);
  auVar3._0_8_ = dVar1 + dVar2;
  auVar3._8_8_ = 0;
  return auVar3;
}

