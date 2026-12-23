
undefined1  [16] FUN_14000f2bc(ulonglong param_1,uint param_2)

{
  int iVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  
  auVar4 = FUN_140022b9c(param_1,param_2 & 0xffff);
  auVar4._8_8_ = auVar4._8_8_;
  auVar4._0_8_ = auVar4._0_8_;
  uVar3 = auVar4._8_8_ >> 0x30 & 0x7fff;
  if (uVar3 < 0x406f) {
    auVar4 = FUN_14001c008(auVar4._0_8_,auVar4._8_8_ & 0x7fffffffffffffff,0,0x406f000000000000);
    if (uVar3 < 0x3ffe) {
      auVar4 = FUN_14001a698(0,0,auVar4._0_8_,auVar4._8_8_);
    }
    else {
      auVar4 = FUN_14001b110(auVar4._0_8_,auVar4._8_8_,0,0x406f000000000000);
      auVar4 = FUN_14001b110(auVar4._0_8_,auVar4._8_8_,auVar4._0_8_,
                             auVar4._8_8_ & 0x7fffffffffffffff);
      uVar2 = auVar4._8_8_;
      uVar3 = auVar4._0_8_;
      iVar1 = FUN_14001c160(uVar3,uVar2,0,0x3ffe000000000000);
      if (iVar1 < 1) {
        iVar1 = FUN_14001c208(uVar3,uVar2,0,0xbffe000000000000);
        auVar5 = FUN_14001c008(uVar3,uVar2,auVar4._0_8_,auVar4._8_8_ & 0x7fffffffffffffff);
        if (iVar1 < 1) {
          auVar5 = FUN_14001c008(auVar5._0_8_,auVar5._8_8_,0,0x3fff000000000000);
        }
      }
      else {
        auVar4 = FUN_14001c008(uVar3,uVar2,auVar4._0_8_,auVar4._8_8_ & 0x7fffffffffffffff);
        auVar5 = FUN_14001b110(auVar4._0_8_,auVar4._8_8_,0,0x3fff000000000000);
      }
      auVar4._8_8_ = auVar5._8_8_ ^ auVar4._8_8_ & 0x8000000000000000;
      auVar4._0_8_ = auVar5._0_8_;
    }
  }
  auVar4 = FUN_140022118(auVar4._0_8_,auVar4._8_8_);
  auVar5._0_8_ = auVar4._0_8_;
  auVar5._8_8_ = auVar4._8_8_ & 0xffff;
  return auVar5;
}

