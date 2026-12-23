
float2 __cdecl __truncdfhf2(double param_1)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar4 = param_1._4_4_ & 0x7fffffff;
  if (uVar4 + 0xc0f00000 < uVar4 + 0xbf100000) {
    uVar5 = param_1._4_4_ & 0x3ff;
    uVar1 = uVar4 >> 10;
    if (uVar5 < 0x201 && (uint)(param_1._0_4_ != 0) <= 0x200 - uVar5) {
      if (uVar5 == 0x200 && param_1._0_4_ == 0) {
        uVar1 = uVar1 & 1;
      }
    }
    else {
      uVar1 = uVar1 + 0x4001;
    }
  }
  else {
    uVar1 = (0x7ff00000 - uVar4) - (uint)(param_1._0_4_ != 0);
    if (((uVar4 < 0x7ff00001 && (uint)(param_1._0_4_ != 0) <= 0x7ff00000 - uVar4) &&
        (uVar4 = uVar4 >> 0x14, uVar4 < 0x40f)) && (uVar1 = 0x3f1 - uVar4, uVar1 < 0x35)) {
      uVar6 = (param_1._4_4_ & 0xfffff) + 0xfffff + (uint)(param_1._0_4_ != 0) +
              (uint)(0xfffffffe < param_1._0_4_ - 1);
      bVar3 = (char)uVar4 + 0xf;
      uVar2 = param_1._0_4_ << (bVar3 & 0x1f);
      uVar5 = uVar2;
      uVar4 = uVar6 << (bVar3 & 0x1f) | param_1._0_4_ >> 0x20 - (bVar3 & 0x1f);
      if ((bVar3 & 0x20) != 0) {
        uVar5 = 0;
        uVar4 = uVar2;
      }
      bVar3 = (byte)uVar1 & 0x1f;
      uVar7 = uVar6 >> ((byte)uVar1 & 0x1f);
      uVar8 = uVar7;
      uVar2 = param_1._0_4_ >> bVar3 | uVar6 << 0x20 - bVar3;
      if ((uVar1 & 0x20) != 0) {
        uVar8 = 0;
        uVar2 = uVar7;
      }
      uVar6 = uVar8 & 0x3ff;
      uVar1 = 0x200;
      if ((uVar6 < 0x201 && (uint)(uVar2 != 0 || (uVar5 != 0 || uVar4 != 0)) <= 0x200 - uVar6) &&
         ((uVar2 == 0 && (uVar5 == 0 && uVar4 == 0)) && uVar6 == 0x200)) {
        uVar1 = (uVar8 >> 10 & 1) + (uVar8 >> 10);
      }
    }
  }
  return (float2)uVar1;
}

