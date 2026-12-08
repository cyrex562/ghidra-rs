
undefined8 * FUN_1400035e0(undefined8 *param_1,undefined4 param_2)

{
  *param_1 = geo::Shape::vftable;
  *(undefined4 *)(param_1 + 1) = param_2;
  DAT_140009230 = DAT_140009230 + 1;
  return param_1;
}

