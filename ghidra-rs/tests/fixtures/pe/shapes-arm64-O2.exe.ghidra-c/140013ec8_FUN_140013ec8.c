
undefined1  [16] FUN_140013ec8(ulonglong param_1,ulonglong param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  int iVar3;
  ulonglong uVar4;
  undefined1 auVar5 [16];
  
  auVar1._8_8_ = param_2;
  auVar1._0_8_ = param_1;
  auVar5._8_8_ = param_2;
  auVar5._0_8_ = param_1;
  uVar4 = param_2 >> 0x30 & 0x7fff;
  if ((uVar4 < 0x406f) && (iVar3 = FUN_14001c208(param_1,param_2,0,0), auVar5 = auVar1, iVar3 != 0))
  {
    if ((longlong)param_2 < 0) {
      auVar5 = FUN_14001b110(param_1,param_2,0,0x406f000000000000);
      auVar5 = FUN_14001c008(auVar5._0_8_,auVar5._8_8_,0,0x406f000000000000);
    }
    else {
      auVar5 = FUN_14001c008(param_1,param_2,0,0x406f000000000000);
      auVar5 = FUN_14001b110(auVar5._0_8_,auVar5._8_8_,0,0x406f000000000000);
    }
    auVar5 = FUN_14001b110(auVar5._0_8_,auVar5._8_8_,param_1,param_2);
    if (uVar4 < 0x3fff) {
      uVar4 = 0x3fff000000000000;
      if (0x7fffffffffffffff < param_2) {
        uVar4 = 0x8000000000000000;
      }
      auVar2._8_8_ = 0;
      auVar2._0_8_ = uVar4;
      auVar5 = auVar2 << 0x40;
    }
    else {
      iVar3 = FUN_14001c208(auVar5._0_8_,auVar5._8_8_,0,0);
      auVar5 = FUN_14001c008(param_1,param_2,auVar5._0_8_,auVar5._8_8_);
      if (iVar3 < 0) {
        auVar5 = FUN_14001c008(auVar5._0_8_,auVar5._8_8_,0,0x3fff000000000000);
      }
    }
  }
  return auVar5;
}

