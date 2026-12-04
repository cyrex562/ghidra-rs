
uint FUN_140026de0(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar4 = param_1 & 0x7fffffffffffffff;
  if (uVar4 + 0xc7f0000000000000 < uVar4 + 0xb810000000000000) {
    uVar3 = (uint)uVar4 & 0x1fffffff;
    uVar2 = (uint)(uVar4 >> 0x1d);
    if (uVar3 < 0x10000001) {
      uVar1 = uVar2 + 0x40000000;
      if (uVar3 == 0x10000000) {
        uVar1 = uVar1 + (uVar2 & 1);
      }
    }
    else {
      uVar1 = uVar2 + 0x40000001;
    }
  }
  else if (uVar4 < 0x7ff0000000000001) {
    uVar1 = 0x7f800000;
    uVar2 = (uint)(uVar4 >> 0x34);
    if (uVar2 < 0x47f) {
      uVar2 = 0x381 - uVar2;
      uVar1 = 0;
      if (uVar2 < 0x35) {
        uVar5 = (param_1 & 0xfffffffffffff) + 0x10000000000000;
        uVar6 = uVar5 >> ((byte)uVar2 & 0x3f);
        uVar2 = (uint)uVar6 & 0x1fffffff | (uint)(uVar5 << ((char)(uVar4 >> 0x34) - 1U & 0x3f) != 0)
        ;
        uVar1 = (uint)(uVar6 >> 0x1d);
        if (uVar2 < 0x10000001) {
          if (uVar2 == 0x10000000) {
            uVar1 = (uVar1 & 1) + uVar1;
          }
        }
        else {
          uVar1 = uVar1 + 1;
        }
      }
    }
  }
  else {
    uVar1 = (uint)(uVar4 >> 0x1d) & 0x3fffff | 0x7fc00000;
  }
  return (uint)(param_1 >> 0x20) & 0x80000000 | uVar1;
}

