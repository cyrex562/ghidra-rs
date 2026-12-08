
undefined8 *
FUN_140003580(undefined8 *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  FUN_1400035e0(param_1,param_2);
  *param_1 = geo::Rect::vftable;
  *(undefined4 *)(param_1 + 2) = param_3;
  *(undefined4 *)((longlong)param_1 + 0x14) = param_4;
  return param_1;
}

