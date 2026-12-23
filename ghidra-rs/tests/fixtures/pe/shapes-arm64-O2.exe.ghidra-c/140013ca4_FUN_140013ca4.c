
void FUN_140013ca4(undefined1 (*param_1) [16],ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  undefined8 param_5)

{
  ulonglong uVar1;
  int iVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  
  auVar3 = FUN_14001c008(param_2,param_3,param_4,param_5);
  auVar3._8_8_ = auVar3._8_8_;
  auVar3._0_8_ = auVar3._0_8_;
  auVar4 = FUN_14001b110(auVar3._0_8_,auVar3._8_8_,param_2,param_3);
  auVar5 = FUN_14001b110(auVar3._0_8_,auVar3._8_8_,auVar4._0_8_,auVar4._8_8_);
  auVar5 = FUN_14001b110(param_2,param_3,auVar5._0_8_,auVar5._8_8_);
  auVar4 = FUN_14001b110(param_4,param_5,auVar4._0_8_,auVar4._8_8_);
  auVar4 = FUN_14001c008(auVar5._0_8_,auVar5._8_8_,auVar4._0_8_,auVar4._8_8_);
  iVar2 = FUN_14001c208(auVar4._0_8_,auVar4._8_8_,0,0);
  if ((iVar2 != 0) && ((auVar3._0_8_ & 1) == 0)) {
    uVar1 = (auVar4._8_8_ ^ auVar3._8_8_) >> 0x3e;
    auVar3._8_8_ = auVar3._8_8_ - ((auVar3._0_8_ | 1) < uVar1);
    auVar3._0_8_ = (auVar3._0_8_ | 1) - uVar1;
  }
  *param_1 = auVar3;
  return;
}

