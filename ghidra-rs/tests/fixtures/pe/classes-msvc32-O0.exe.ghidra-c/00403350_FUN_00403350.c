
void __fastcall FUN_00403350(undefined4 *param_1)

{
  *param_1 = Widget::vftable;
  param_1[2] = Widget::vftable;
  param_1[4] = 0xffffffff;
  FUN_004032a0(param_1 + 2);
  FUN_004032c0(param_1);
  return;
}

