
undefined8 * FUN_140003620(undefined8 *param_1,undefined4 param_2,undefined4 param_3)

{
  FUN_140003580(param_1,param_2,param_3,param_3);
  *param_1 = geo::Square::vftable;
  *(undefined4 *)(param_1 + 3) = param_3;
  return param_1;
}

