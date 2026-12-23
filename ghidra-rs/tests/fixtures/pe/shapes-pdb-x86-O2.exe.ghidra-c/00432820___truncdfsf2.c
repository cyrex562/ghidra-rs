
float __cdecl __truncdfsf2(double param_1)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar4 = param_1._4_4_ & 0x7fffffff;
  if (uVar4 + 0xc7f00000 < uVar4 + 0xb8100000) {
    uVar4 = param_1._4_4_ << 3 | param_1._0_4_ >> 0x1d;
    uVar5 = uVar4 + 0x40000000;
    if ((param_1._0_4_ & 0x1fffffff) < 0x10000001) {
      if ((param_1._0_4_ & 0x1fffffff) == 0x10000000) {
        uVar5 = uVar5 + (param_1._0_4_ >> 0x1d & 1);
      }
    }
    else {
      uVar5 = uVar4 + 0x40000001;
    }
  }
  else if (uVar4 < 0x7ff00001 && (uint)(param_1._0_4_ != 0) <= 0x7ff00000 - uVar4) {
    uVar4 = uVar4 >> 0x14;
    uVar5 = 0x7f800000;
    if (uVar4 < 0x47f) {
      uVar5 = 0;
      uVar1 = 0x381 - uVar4;
      if (uVar1 < 0x35) {
        uVar6 = (param_1._4_4_ & 0xfffff) + 0xfffff + (uint)(param_1._0_4_ != 0) +
                (uint)(0xfffffffe < param_1._0_4_ - 1);
        bVar3 = (char)uVar4 - 1;
        uVar5 = param_1._0_4_ << (bVar3 & 0x1f);
        uVar2 = uVar5;
        uVar4 = uVar6 << (bVar3 & 0x1f) | param_1._0_4_ >> 0x20 - (bVar3 & 0x1f);
        if ((bVar3 & 0x20) != 0) {
          uVar2 = 0;
          uVar4 = uVar5;
        }
        bVar3 = (byte)uVar1 & 0x1f;
        uVar7 = uVar6 >> ((byte)uVar1 & 0x1f);
        uVar5 = uVar7;
        uVar6 = param_1._0_4_ >> bVar3 | uVar6 << 0x20 - bVar3;
        if ((uVar1 & 0x20) != 0) {
          uVar5 = 0;
          uVar6 = uVar7;
        }
        uVar5 = uVar5 << 3 | uVar6 >> 0x1d;
        uVar4 = uVar6 & 0x1fffffff | (uint)(uVar2 != 0 || uVar4 != 0);
        if (uVar4 < 0x10000001) {
          if (uVar4 == 0x10000000) {
            uVar5 = uVar5 + (uVar6 >> 0x1d & 1);
          }
        }
        else {
          uVar5 = uVar5 + 1;
        }
      }
    }
  }
  else {
    uVar5 = (param_1._4_4_ & 0x7ffff) << 3 | param_1._0_4_ >> 0x1d | 0x7fc00000;
  }
  return (float)(param_1._4_4_ & 0x80000000 | uVar5);
}

