
undefined8 * FUN_140003440(undefined8 *param_1,undefined4 param_2,undefined4 param_3)

{
  FUN_1400035e0(param_1,param_2);
  *param_1 = geo::Circle::vftable;
  *(undefined4 *)(param_1 + 2) = param_3;
  return param_1;
}

