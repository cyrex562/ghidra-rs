
void FUN_180013950(ulonglong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  undefined8 param_5,uint param_6)

{
  longlong lVar1;
  int iVar2;
  longlong lVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 local_80 [16];
  ulonglong local_70;
  ulonglong uStack_68;
  
  auVar4 = FUN_18001bdf8(param_2,param_3,param_4,param_5);
  auVar4._8_8_ = auVar4._8_8_;
  auVar4._0_8_ = auVar4._0_8_;
  auVar5 = FUN_18001af00(auVar4._0_8_,auVar4._8_8_,param_2,param_3);
  auVar6 = FUN_18001af00(auVar4._0_8_,auVar4._8_8_,auVar5._0_8_,auVar5._8_8_);
  auVar6 = FUN_18001af00(param_2,param_3,auVar6._0_8_,auVar6._8_8_);
  auVar5 = FUN_18001af00(param_4,param_5,auVar5._0_8_,auVar5._8_8_);
  auVar5 = FUN_18001bdf8(auVar6._0_8_,auVar6._8_8_,auVar5._0_8_,auVar5._8_8_);
  iVar2 = FUN_18001bff8(auVar5._0_8_,auVar5._8_8_,0,0);
  if ((iVar2 != 0) && (((auVar4._0_8_ & 1) == 0) != ((auVar4._14_2_ & 0x7fff) + param_6 != 0))) {
    lVar3 = (longlong)(auVar5._8_8_ ^ auVar4._8_8_) >> 0x3f;
    lVar1 = auVar4._0_8_ + lVar3 * 2;
    lVar3 = auVar4._8_8_ - (auVar4._0_8_ < (ulonglong)(lVar3 * -2));
    if (lVar1 == -1) {
      lVar3 = lVar3 + 1;
    }
    auVar4._8_8_ = lVar3;
    auVar4._0_8_ = lVar1 + 1;
  }
  local_80 = auVar4;
  FUN_18000a1b4(&local_70,(ulonglong *)local_80,(ulonglong)param_6);
  param_1[1] = uStack_68;
  *param_1 = local_70;
  return;
}

