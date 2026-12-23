
double __cdecl __truncxfdf2(float10 param_1)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  
  uVar1 = (uint)param_1._8_2_;
  uVar3 = uVar1 & 0x7fff;
  uVar5 = param_1._4_4_ & 0x7fffffff;
  if ((ushort)((short)uVar3 + 0xc3ffU) < (ushort)((short)uVar3 + 0xbc01U)) {
    uVar6 = param_1._4_4_ << 0x15 | param_1._0_4_ >> 0xb;
    if (0x400 < (param_1._0_4_ & 0x7ff)) {
      bVar8 = 0xfffffffe < uVar6;
      uVar6 = uVar6 + 1;
      uVar4 = (uVar1 * 0x100000 | uVar5 >> 0xb) + 0x40000000 + (uint)bVar8;
      goto LAB_00432498;
    }
    uVar4 = uVar1 * 0x100000 + 0x40000000 + (uVar5 >> 0xb);
    if ((param_1._0_4_ & 0x7ff) != 0x400) goto LAB_00432498;
  }
  else {
    if ((param_1._0_4_ != 0 || uVar5 != 0) && uVar3 == 0x7fff) {
      uVar6 = param_1._0_4_ >> 0xb | param_1._4_4_ << 0x15;
      uVar4 = param_1._4_4_ >> 0xb | 0x7ff80000;
      goto LAB_00432498;
    }
    if (0x43fe < uVar3) {
      uVar4 = 0x7ff00000;
      uVar6 = 0;
      goto LAB_00432498;
    }
    uVar6 = 0;
    uVar4 = 0;
    if (uVar3 < 0x3bc1) goto LAB_00432498;
    bVar2 = -(char)((unkuint10)param_1 >> 0x40);
    uVar3 = uVar5 >> (bVar2 & 0x1f);
    uVar4 = uVar3;
    if ((bVar2 & 0x20) != 0) {
      uVar4 = 0;
    }
    uVar7 = param_1._0_4_ >> (bVar2 & 0x1f) | uVar5 << 0x20 - (bVar2 & 0x1f);
    if ((bVar2 & 0x20) != 0) {
      uVar7 = uVar3;
    }
    uVar6 = param_1._0_4_ << (bVar2 & 0x1f);
    uVar3 = 0;
    if ((bVar2 & 0x20) == 0) {
      uVar3 = uVar6;
    }
    uVar5 = uVar5 << (bVar2 & 0x1f) | param_1._0_4_ >> 0x20 - (bVar2 & 0x1f);
    if ((bVar2 & 0x20) != 0) {
      uVar5 = uVar6;
    }
    uVar6 = uVar4 << 0x15 | uVar7 >> 0xb;
    uVar4 = uVar4 >> 0xb;
    uVar3 = uVar7 & 0x7ff | (uint)(uVar5 != 0 || uVar3 != 0);
    if (0x400 < uVar3) {
      bVar8 = 0xfffffffe < uVar6;
      uVar6 = uVar6 + 1;
      uVar4 = uVar4 + bVar8;
      goto LAB_00432498;
    }
    if (uVar3 != 0x400) goto LAB_00432498;
  }
  bVar8 = CARRY4(uVar6,uVar6 & 1);
  uVar6 = uVar6 + (uVar6 & 1);
  uVar4 = uVar4 + bVar8;
LAB_00432498:
  return (double)CONCAT44((uVar1 & 0x8000) << 0x10 | uVar4,uVar6);
}

