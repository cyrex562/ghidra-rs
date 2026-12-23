
undefined1  [16] FUN_18002298c(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined1 auVar4 [16];
  
  uVar1 = param_2 & 0x7fff;
  if ((uVar1 == 0) && (param_1 == 0)) {
    uVar2 = 0;
    lVar3 = 0;
  }
  else {
    lVar3 = param_1 << 0x31;
    uVar2 = param_1 >> 0xf;
    if ((param_1 & 0x8000000000000000) != 0) {
      uVar2 = param_1 >> 0xf & 0xffffffffffff | (ulonglong)uVar1 << 0x30;
    }
    if (uVar1 == 0x7fff) {
      uVar2 = param_1 >> 0xf | 0x7fff000000000000;
    }
  }
  auVar4._8_8_ = uVar2 | (ulonglong)((param_2 & 0xffff) >> 0xf) << 0x3f;
  auVar4._0_8_ = lVar3;
  return auVar4;
}

