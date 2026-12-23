
undefined1  [16]
FUN_1400124d0(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  auVar12._8_8_ = param_2;
  auVar12._0_8_ = param_1;
  iVar2 = FUN_14001c208(param_3,param_4,0,0);
  if ((iVar2 == 0) || (iVar2 = FUN_14001c208(param_3,param_4,param_3,param_4), iVar2 != 0)) {
LAB_1400125cc:
    auVar12 = FUN_14001a698(param_1,param_2,param_3,param_4);
    auVar11 = FUN_14001a698(param_1,param_2,param_3,param_4);
    auVar12 = FUN_140019514(auVar12._0_8_,auVar12._8_8_,auVar11._0_8_,auVar11._8_8_);
    return auVar12;
  }
  uVar10 = param_2 >> 0x30 & 0x7fff;
  if ((int)uVar10 == 0x7fff) goto LAB_1400125cc;
  uVar7 = param_2 & 0x7fffffffffffffff;
  iVar2 = FUN_14001c208(param_1,param_2 & 0x7fffffffffffffff,param_3,param_4 & 0x7fffffffffffffff);
  if (iVar2 < 1) {
    if (iVar2 != 0) {
      return auVar12;
    }
    goto LAB_14001272c;
  }
  uVar8 = param_4 >> 0x30 & 0x7fff;
  iVar2 = (int)uVar8;
  if ((int)uVar10 == 0) {
    auVar12 = FUN_14001a698(param_1,param_2 & 0x7fffffffffffffff,0,0x4077000000000000);
    uVar7 = auVar12._8_8_;
    uVar6 = auVar12._0_8_;
    uVar10 = (uVar7 >> 0x30) + 0xffffff88;
    if (iVar2 == 0) goto LAB_140012674;
LAB_14001256c:
    uVar7 = uVar7 & 0xffffffffffff | 0x1000000000000;
    uVar3 = param_4 & 0xffffffffffff | 0x1000000000000;
    if ((int)uVar10 <= iVar2) goto LAB_140012584;
LAB_1400126c8:
    do {
      while( true ) {
        uVar4 = uVar6 - param_3;
        lVar5 = uVar7 - (uVar3 + (uVar6 < param_3));
        if (lVar5 < 0) break;
        if (lVar5 == 0 && uVar4 == 0) goto LAB_14001272c;
        uVar7 = uVar4 >> 0x3f | lVar5 * 2;
        uVar9 = (int)uVar10 - 1;
        uVar10 = (ulonglong)uVar9;
        uVar6 = uVar4 * 2;
        if ((int)uVar9 <= (int)uVar8) goto LAB_1400126f0;
      }
      uVar7 = uVar6 >> 0x3f | uVar7 << 1;
      uVar9 = (int)uVar10 - 1;
      uVar10 = (ulonglong)uVar9;
      uVar6 = uVar6 << 1;
    } while ((int)uVar8 < (int)uVar9);
LAB_1400126f0:
    uVar10 = uVar8 & 0xffffffff;
    uVar8 = uVar6 - param_3;
    uVar3 = uVar7 - (uVar3 + (uVar6 < param_3));
  }
  else {
    uVar6 = param_1;
    if (iVar2 != 0) goto LAB_14001256c;
LAB_140012674:
    auVar12 = FUN_14001a698(param_3,param_4 & 0x7fffffffffffffff,0,0x4077000000000000);
    param_3 = auVar12._0_8_;
    uVar8 = (auVar12._8_8_ >> 0x30) + 0xffffff88;
    uVar7 = uVar7 & 0xffffffffffff | 0x1000000000000;
    uVar3 = auVar12._8_8_ & 0xffffffffffff | 0x1000000000000;
    if ((int)uVar8 < (int)uVar10) goto LAB_1400126c8;
LAB_140012584:
    uVar8 = uVar6 - param_3;
    uVar3 = uVar7 - (uVar3 + (uVar6 < param_3));
  }
  uVar9 = (uint)uVar10;
  if ((longlong)uVar3 < 0) {
    uVar4 = uVar7 >> 0x30;
  }
  else {
    if (uVar3 == 0 && uVar8 == 0) {
LAB_14001272c:
      auVar12 = FUN_14001a698(0,0,param_1,param_2);
      return auVar12;
    }
    uVar4 = uVar3 >> 0x30;
    uVar6 = uVar8;
    uVar7 = uVar3;
  }
  while (uVar4 == 0) {
    uVar8 = uVar6 >> 0x3f;
    uVar6 = uVar6 << 1;
    uVar9 = (int)uVar10 - 1;
    uVar10 = (ulonglong)uVar9;
    uVar4 = (uVar7 & 0x7fffffffffffffff) >> 0x2f;
    uVar7 = uVar8 | uVar7 << 1;
  }
  uVar1 = (ushort)(param_2 >> 0x30) & 0x8000;
  if ((int)uVar9 < 1) {
    auVar12 = FUN_14001a698(uVar6,uVar7 & 0xffffffffffff | (ulonglong)(uVar9 + 0x78 | uVar1) << 0x30
                            ,0,0x3f87000000000000);
    return auVar12;
  }
  auVar11._8_8_ = uVar7 & 0xffffffffffff | (ulonglong)(uVar1 | uVar9) << 0x30;
  auVar11._0_8_ = uVar6;
  return auVar11;
}

