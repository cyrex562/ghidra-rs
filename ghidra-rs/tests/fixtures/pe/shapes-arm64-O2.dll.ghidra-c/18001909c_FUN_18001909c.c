
undefined1  [16] FUN_18001909c(undefined8 param_1,undefined8 param_2,uint param_3)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined8 uStack_50;
  undefined8 local_48;
  
  auVar7._8_8_ = param_2;
  auVar7._0_8_ = param_1;
  puVar3 = &uStack_50;
  auVar6 = ZEXT816(0x3fff000000000000) << 0x40;
  uVar1 = param_3;
  auVar2 = ZEXT816(0x3fff000000000000) << 0x40;
  while( true ) {
    uVar5 = auVar7._0_8_;
    uVar4 = auVar7._8_8_;
    if ((uVar1 & 1) != 0) {
      auVar6 = FUN_18001a488(auVar2._0_8_,auVar2._8_8_,uVar5,uVar4);
    }
    if (uVar1 + 1 < 3) break;
    uVar1 = (int)uVar1 / 2;
    auVar7 = FUN_18001a488(uVar5,uVar4,uVar5,uVar4);
    auVar2 = auVar6;
  }
  if ((int)param_3 < 0) {
    auVar6 = FUN_180019304(0,0x3fff000000000000,auVar6._0_8_,auVar6._8_8_);
  }
  else {
    puVar3 = &local_48;
  }
  *puVar3 = auVar6._8_8_;
  return auVar6;
}

