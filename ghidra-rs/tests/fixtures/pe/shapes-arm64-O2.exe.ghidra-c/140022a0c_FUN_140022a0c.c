
uint FUN_140022a0c(undefined1 param_1 [16])

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar4 = param_1._0_8_;
  uVar3 = uVar4 & 0x7fffffffffffffff;
  uVar2 = (uint)(uVar3 >> 0x20);
  if (uVar3 + 0xc0f0000000000000 < uVar3 + 0xbf10000000000000) {
    uVar1 = (uVar2 >> 10) + 0x4000;
    if ((uVar4 & 0x3ffffffffff) == 0x20000000000) {
      uVar1 = uVar1 + (uVar2 >> 10 & 1);
    }
    uVar2 = (uVar2 >> 10) + 0x4001;
    if ((uVar4 & 0x3ffffffffff) < 0x20000000001) {
      uVar2 = uVar1;
    }
  }
  else if (uVar3 < 0x7ff0000000000001) {
    if (uVar3 >> 0x34 < 0x40f) {
      uVar1 = 0x3f1 - (uVar2 >> 0x14);
      if (uVar1 < 0x35) {
        uVar3 = uVar4 & 0xfffffffffffff | 0x10000000000000;
        uVar4 = uVar3 >> ((ulonglong)uVar1 & 0x3f);
        uVar3 = uVar4 & 0x3ffffffffff |
                (ulonglong)(uVar3 << ((ulonglong)((uVar2 >> 0x14) + 0xf) & 0x3f) != 0);
        uVar1 = (uint)(uVar4 >> 0x20);
        uVar2 = uVar1 >> 10;
        if (uVar3 < 0x20000000001) {
          if (uVar3 == 0x20000000000) {
            uVar2 = (uVar1 >> 10 & 1) + uVar2;
          }
        }
        else {
          uVar2 = uVar2 + 1;
        }
      }
      else {
        uVar2 = 0;
      }
    }
    else {
      uVar2 = 0x7c00;
    }
  }
  else {
    uVar2 = uVar2 >> 10 & 0x1ff | 0x7e00;
  }
  return uVar2 | param_1._6_2_ & 0x8000;
}

