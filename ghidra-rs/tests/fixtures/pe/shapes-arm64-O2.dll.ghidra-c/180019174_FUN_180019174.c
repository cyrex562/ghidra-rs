
undefined1  [16] FUN_180019174(ulonglong param_1,ulonglong param_2,uint param_3)

{
  uint uVar1;
  uint uVar2;
  ulonglong *puVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  ulonglong uStack_50;
  ulonglong local_48;
  
  puVar3 = &uStack_50;
  uVar4 = param_2 & 0xffff;
  auVar5._8_8_ = 0x3fff;
  auVar5._0_8_ = 0x8000000000000000;
  uVar1 = param_3;
  while( true ) {
    uVar2 = (uint)uVar4;
    if ((uVar1 & 1) != 0) {
      auVar5 = FUN_18001a868(auVar5._0_8_,auVar5._8_4_,param_1,uVar2);
    }
    if (uVar1 + 1 < 3) break;
    uVar1 = (int)uVar1 / 2;
    auVar6 = FUN_18001a868(param_1,uVar2,param_1,uVar2);
    uVar4 = auVar6._8_8_;
    param_1 = auVar6._0_8_;
  }
  if ((int)param_3 < 0) {
    auVar5 = FUN_1800198fc(0x8000000000000000,0x3fff,auVar5._0_8_,auVar5._8_4_);
  }
  else {
    puVar3 = &local_48;
  }
  auVar6._8_8_ = auVar5._8_8_ & 0xffff;
  *puVar3 = auVar5._8_8_;
  auVar6._0_8_ = auVar5._0_8_;
  return auVar6;
}

