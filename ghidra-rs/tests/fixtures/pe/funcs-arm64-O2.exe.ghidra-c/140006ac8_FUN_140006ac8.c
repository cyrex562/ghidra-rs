
undefined1  [16] FUN_140006ac8(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 local_48 [16];
  undefined1 *local_38;
  
  auVar6 = FUN_14002222c(param_1,param_2 & 0xffff);
  auVar6._8_8_ = auVar6._8_8_;
  auVar6._0_8_ = auVar6._0_8_;
  uVar4 = auVar6._14_2_ & 0x7fff;
  if (uVar4 < 0x406f) {
    uVar1 = uVar4 - 0x3fef;
    if (uVar4 < 0x3fff) {
      uVar1 = 1;
    }
    uVar5 = 0xffffffffffffffff >> ((ulonglong)uVar1 & 0x3f);
    bVar3 = (uVar1 & 0x40) == 0;
    uVar2 = 0;
    if (bVar3) {
      uVar2 = uVar5;
    }
    if (bVar3) {
      uVar5 = -2L << ((ulonglong)~uVar1 & 0x3f) | uVar5;
    }
    if ((uVar5 & auVar6._0_8_) != 0 || (uVar2 & auVar6._8_8_) != 0) {
      local_48 = FUN_14001b698(auVar6._0_8_,auVar6._8_8_,0,0x4077000000000000);
      local_38 = local_48;
      auVar6._8_8_ = auVar6._8_8_ & (uVar2 ^ 0xffffffffffffffff);
      auVar6._0_8_ = auVar6._0_8_ & (uVar5 ^ 0xffffffffffffffff);
    }
  }
  auVar6 = FUN_1400217a8(auVar6._0_8_,auVar6._8_8_);
  auVar7._0_8_ = auVar6._0_8_;
  auVar7._8_8_ = auVar6._8_8_ & 0xffff;
  return auVar7;
}

