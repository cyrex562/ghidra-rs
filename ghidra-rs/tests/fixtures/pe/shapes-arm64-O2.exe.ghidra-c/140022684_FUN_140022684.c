
uint FUN_140022684(undefined1 param_1 [16])

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = param_1._0_8_;
  uVar1 = uVar2 & 0x7fffffffffffffff;
  if (uVar1 + 0xc7f0000000000000 < uVar1 + 0xb810000000000000) {
    uVar3 = (uint)(uVar1 >> 0x1d);
    uVar4 = uVar3 + 0x40000000;
    if ((uVar2 & 0x1fffffff) == 0x10000000) {
      uVar4 = uVar3 + 0x40000000 + (uVar3 & 1);
    }
    uVar3 = uVar3 + 0x40000001;
    if ((uVar2 & 0x1fffffff) < 0x10000001) {
      uVar3 = uVar4;
    }
  }
  else if (uVar1 < 0x7ff0000000000001) {
    if (uVar1 >> 0x34 < 0x47f) {
      uVar4 = (uint)(uVar1 >> 0x34);
      uVar3 = 0x381 - uVar4;
      if (uVar3 < 0x35) {
        uVar1 = uVar2 & 0xfffffffffffff | 0x10000000000000;
        uVar2 = uVar1 >> ((ulonglong)uVar3 & 0x3f);
        uVar1 = uVar2 & 0x1fffffff | (ulonglong)(uVar1 << ((ulonglong)(uVar4 - 1) & 0x3f) != 0);
        uVar3 = (uint)(uVar2 >> 0x1d);
        if (uVar1 < 0x10000001) {
          if (uVar1 == 0x10000000) {
            uVar3 = (uVar3 & 1) + uVar3;
          }
        }
        else {
          uVar3 = uVar3 + 1;
        }
      }
      else {
        uVar3 = 0;
      }
    }
    else {
      uVar3 = 0x7f800000;
    }
  }
  else {
    uVar3 = (uint)(uVar1 >> 0x1d) & 0x3fffff | 0x7fc00000;
  }
  return uVar3 | param_1._4_4_ & 0x80000000;
}

