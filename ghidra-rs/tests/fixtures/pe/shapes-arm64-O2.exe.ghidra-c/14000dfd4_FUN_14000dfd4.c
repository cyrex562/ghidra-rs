
void FUN_14000dfd4(undefined1 (*param_1) [16],ulonglong *param_2,ulonglong param_3,ulonglong param_4
                  ,int param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  
  auVar5 = FUN_14001a698(*param_2,param_2[1],*param_2,param_2[1]);
  uVar3 = auVar5._8_8_;
  uVar1 = auVar5._0_8_;
  auVar5 = FUN_14001a698(uVar1,uVar3,*param_2,param_2[1]);
  uVar4 = auVar5._8_8_;
  uVar2 = auVar5._0_8_;
  auVar5 = FUN_14001a698(uVar1,uVar3,0xf000000000000000,0x3fab3d19ffd7ad8b);
  auVar5 = FUN_14001c008(0xd000000000000000,0xbfb476190e2627fc,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0xe000000000000000,0x3fbd71b8ee2094ba,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0x3000000000000000,0xbfc62f49b46796fe,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0x9d8ab423f5c47870,0x3fce952c77030a96,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0xdc97972aded68d8d,0xbfd6ae7f3e733b81,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0x97c5c00cfa3d6509,0x3fde6124613a86d0,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0x38fe73426974ae93,0xbfe5ae64567f544e,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0x38faac1c557167fe,0x3fec71de3a556c73,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0xa01a01a019f8f785,0xbff2a01a01a01a01,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_14001c008(0x111111111111107f,0x3ff8111111111111,auVar5._0_8_,auVar5._8_8_);
  if (param_5 == 0) {
    auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
    auVar5 = FUN_14001c008(0x5555555555555555,0xbffc555555555555,auVar5._0_8_,auVar5._8_8_);
    auVar5 = FUN_14001a698(uVar2,uVar4,auVar5._0_8_,auVar5._8_8_);
    auVar5 = FUN_14001c008(*param_2,param_2[1],auVar5._0_8_,auVar5._8_8_);
  }
  else {
    auVar6 = FUN_14001a698(0,0x3ffe000000000000,param_3,param_4);
    auVar5 = FUN_14001a698(uVar2,uVar4,auVar5._0_8_,auVar5._8_8_);
    auVar5 = FUN_14001b110(auVar6._0_8_,auVar6._8_8_,auVar5._0_8_,auVar5._8_8_);
    auVar5 = FUN_14001a698(uVar1,uVar3,auVar5._0_8_,auVar5._8_8_);
    auVar5 = FUN_14001b110(auVar5._0_8_,auVar5._8_8_,param_3,param_4);
    auVar6 = FUN_14001a698(uVar2,uVar4,0x5555555555555555,0xbffc555555555555);
    auVar5 = FUN_14001b110(auVar5._0_8_,auVar5._8_8_,auVar6._0_8_,auVar6._8_8_);
    auVar5 = FUN_14001b110(*param_2,param_2[1],auVar5._0_8_,auVar5._8_8_);
  }
  *param_1 = auVar5;
  return;
}

