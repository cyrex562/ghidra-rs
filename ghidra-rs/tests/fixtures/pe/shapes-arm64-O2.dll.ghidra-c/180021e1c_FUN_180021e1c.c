
uint FUN_180021e1c(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = param_1 & 0x7fffffff;
  if (uVar4 + 0xc7800000 < uVar4 + 0xb8800000) {
    uVar1 = (uVar4 >> 0xd) + 0x4000;
    if ((param_1 & 0x1fff) == 0x1000) {
      uVar1 = uVar1 + (uVar4 >> 0xd & 1);
    }
    uVar4 = (uVar4 >> 0xd) + 0x4001;
    if ((param_1 & 0x1fff) < 0x1001) {
      uVar4 = uVar1;
    }
  }
  else if (uVar4 < 0x7f800001) {
    uVar4 = uVar4 >> 0x17;
    if (uVar4 < 0x8f) {
      if (0x71 - uVar4 < 0x18) {
        uVar1 = param_1 & 0x7fffff | 0x800000;
        uVar2 = uVar1 >> (ulonglong)(0x71 - uVar4 & 0x1f);
        uVar3 = uVar2 >> 0xd;
        uVar1 = uVar2 & 0x1fff | (uint)(uVar1 << (ulonglong)(uVar4 + 0xf & 0x1f) != 0);
        uVar4 = uVar3;
        if (uVar1 == 0x1000) {
          uVar4 = (uVar2 >> 0xd & 1) + uVar3;
        }
        if (0x1000 < uVar1) {
          uVar4 = uVar3 + 1;
        }
      }
      else {
        uVar4 = 0;
      }
    }
    else {
      uVar4 = 0x7c00;
    }
  }
  else {
    uVar4 = uVar4 >> 0xd & 0x1ff | 0x7e00;
  }
  return uVar4 | (param_1 >> 0x1f) << 0xf;
}

