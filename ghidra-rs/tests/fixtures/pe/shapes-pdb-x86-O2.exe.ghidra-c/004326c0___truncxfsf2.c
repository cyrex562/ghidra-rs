
float __cdecl __truncxfsf2(float10 param_1)

{
  bool bVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  uVar2 = (uint)param_1._8_2_;
  uVar4 = uVar2 & 0x7fff;
  uVar6 = param_1._4_4_ & 0x7fffffff;
  if ((ushort)((short)uVar4 + 0xc07fU) < (ushort)((short)uVar4 + 0xbf81U)) {
    uVar4 = param_1._4_4_ & 0xff;
    uVar6 = uVar6 >> 8;
    if (0x80 < uVar4 || 0x80 - uVar4 < (uint)(param_1._0_4_ != 0)) {
      uVar5 = (uVar2 * 0x800000 | uVar6) + 0x40000001;
      goto LAB_004327f3;
    }
    uVar5 = uVar2 * 0x800000 + 0x40000000 + uVar6;
    if (param_1._0_4_ != 0 || uVar4 != 0x80) goto LAB_004327f3;
  }
  else {
    if ((param_1._0_4_ != 0 || uVar6 != 0) && uVar4 == 0x7fff) {
      uVar5 = param_1._4_4_ >> 8 | 0x7fc00000;
      goto LAB_004327f3;
    }
    uVar5 = 0x7f800000;
    if ((0x407e < uVar4) || (uVar5 = 0, uVar4 < 0x3f41)) goto LAB_004327f3;
    bVar3 = -(char)((unkuint10)param_1 >> 0x40);
    uVar4 = uVar6 >> (bVar3 & 0x1f);
    uVar5 = uVar4;
    if ((bVar3 & 0x20) != 0) {
      uVar5 = 0;
    }
    uVar8 = param_1._0_4_ >> (bVar3 & 0x1f) | uVar6 << 0x20 - (bVar3 & 0x1f);
    if ((bVar3 & 0x20) != 0) {
      uVar8 = uVar4;
    }
    uVar7 = param_1._0_4_ << (bVar3 & 0x1f);
    uVar4 = 0;
    if ((bVar3 & 0x20) == 0) {
      uVar4 = uVar7;
    }
    uVar6 = uVar6 << (bVar3 & 0x1f) | param_1._0_4_ >> 0x20 - (bVar3 & 0x1f);
    if ((bVar3 & 0x20) != 0) {
      uVar6 = uVar7;
    }
    uVar7 = uVar5 & 0xff;
    bVar1 = uVar6 != 0 || uVar4 != 0;
    uVar5 = uVar5 >> 8;
    if (0x80 < uVar7 || 0x80 - uVar7 < (uint)(bVar1 || uVar8 != 0)) {
      uVar5 = uVar5 + 1;
      goto LAB_004327f3;
    }
    if ((bVar1 || uVar8 != 0) || uVar7 != 0x80) goto LAB_004327f3;
    uVar6 = uVar5;
  }
  uVar5 = uVar5 + (uVar6 & 1);
LAB_004327f3:
  return (float)((uVar2 & 0x8000) << 0x10 | uVar5);
}

