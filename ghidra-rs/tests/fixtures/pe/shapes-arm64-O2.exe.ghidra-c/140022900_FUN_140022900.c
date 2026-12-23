
uint FUN_140022900(ulonglong param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar2 = param_2 & 0x7fff;
  uVar3 = param_1 & 0x7fffffffffffffff;
  if ((uVar2 - 0x3ff1 & 0xffff) < (uVar2 - 0x400f & 0xffff)) {
    uVar1 = (uint)(uVar3 >> 0x20);
    uVar2 = uVar1 >> 0x15 | param_2 << 10;
    if ((param_1 & 0x1fffffffffffff) < 0x10000000000001) {
      uVar2 = uVar2 + 0x4000;
      if ((param_1 & 0x1fffffffffffff) == 0x10000000000000) {
        uVar2 = uVar2 + (uVar1 >> 0x15 & 1);
      }
    }
    else {
      uVar2 = uVar2 + 0x4001;
    }
  }
  else if ((uVar2 == 0x7fff) && (uVar3 != 0)) {
    uVar2 = (uint)(param_1 >> 0x35) | 0x7e00;
  }
  else if (uVar2 < 0x400f) {
    if (uVar2 < 0x3fb1) {
      uVar2 = 0;
    }
    else {
      uVar4 = uVar3 >> ((ulonglong)(0x30 - param_2) & 0x3f);
      uVar3 = uVar4 & 0x1fffffffffffff |
              (ulonglong)(uVar3 << ((ulonglong)(0x30 - param_2) & 0x3f) != 0);
      uVar1 = (uint)(uVar4 >> 0x20);
      uVar2 = uVar1 >> 0x15;
      if (uVar3 < 0x10000000000001) {
        if (uVar3 == 0x10000000000000) {
          uVar2 = (uVar1 >> 0x15 & 1) + uVar2;
        }
      }
      else {
        uVar2 = uVar2 + 1;
      }
    }
  }
  else {
    uVar2 = 0x7c00;
  }
  return uVar2 | param_2 & 0xffff8000;
}

