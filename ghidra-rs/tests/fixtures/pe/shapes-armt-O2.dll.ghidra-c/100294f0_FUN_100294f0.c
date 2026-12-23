
uint FUN_100294f0(uint param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar4 = param_2 & 0x7fffffff;
  if (uVar4 + 0xc7f00000 < uVar4 + 0xb8100000) {
    uVar3 = param_1 >> 0x1d | param_2 << 3;
    if ((param_1 & 0x1fffffff) < 0x10000001) {
      uVar3 = uVar3 + 0x40000000;
      if ((param_1 & 0x1fffffff) == 0x10000000) {
        uVar3 = uVar3 + (param_1 >> 0x1d & 1);
      }
    }
    else {
      uVar3 = uVar3 + 0x40000001;
    }
  }
  else if (uVar4 < 0x7ff00000 || 0x7ff00000 - uVar4 < (uint)(param_1 == 0)) {
    if (uVar4 < 0x47f00000) {
      uVar3 = -(uVar4 >> 0x14) + 0x381;
      if (uVar3 < 0x35) {
        uVar1 = (uVar4 >> 0x14) - 1 & 0x3f;
        uVar5 = param_2 & 0xfffff | 0x100000;
        uVar7 = uVar5 << uVar1 | param_1 >> (0x20 - uVar1 & 0xff);
        uVar6 = uVar1 - 0x20;
        if (-1 < (int)uVar6) {
          uVar7 = param_1 << (uVar6 & 0xff);
        }
        iVar2 = param_1 << uVar1;
        if (-1 < (int)uVar6) {
          iVar2 = 0;
        }
        uVar1 = param_1 >> (uVar3 & 0xff) | uVar5 << (0x20 - uVar3 & 0xff);
        uVar4 = -(uVar4 >> 0x14) + 0x361;
        if (-1 < (int)uVar4) {
          uVar1 = uVar5 >> (uVar4 & 0xff);
        }
        uVar5 = uVar5 >> (uVar3 & 0xff);
        if (-1 < (int)uVar4) {
          uVar5 = 0;
        }
        uVar3 = uVar1 >> 0x1d | uVar5 << 3;
        uVar4 = (uint)(iVar2 != 0 || uVar7 != 0) | uVar1 & 0x1fffffff;
        if (uVar4 < 0x10000001) {
          if (uVar4 == 0x10000000) {
            uVar3 = uVar3 + (uVar1 >> 0x1d & 1);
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
    uVar3 = param_1 >> 0x1d | (param_2 & 0x7ffff) << 3 | 0x7fc00000;
  }
  return param_2 & 0x80000000 | uVar3;
}

