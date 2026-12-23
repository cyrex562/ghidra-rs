
undefined1  [16] FUN_140023860(ulonglong param_1,longlong param_2,uint param_3)

{
  ulonglong uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  
  uVar1 = (ulonglong)param_3;
  if ((int)param_3 < 0x40) {
    if (param_3 != 0) {
      auVar3._8_8_ = param_2 >> (uVar1 & 0x3f);
      auVar3._0_8_ = param_2 << ((ulonglong)-param_3 & 0x3f) | param_1 >> (uVar1 & 0x3f);
      return auVar3;
    }
  }
  else {
    param_1 = param_2 >> (uVar1 & 0x3f);
    param_2 = param_2 >> 0x3f;
  }
  auVar2._8_8_ = param_2;
  auVar2._0_8_ = param_1;
  return auVar2;
}

