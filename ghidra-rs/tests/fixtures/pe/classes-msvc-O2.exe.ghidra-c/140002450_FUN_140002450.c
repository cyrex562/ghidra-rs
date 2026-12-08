
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_140002450(uint param_1)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  char *_Str;
  size_t sVar4;
  ulonglong uVar5;
  int iVar6;
  undefined8 ****ppppuVar7;
  uint uVar8;
  uint uVar9;
  longlong *plVar10;
  longlong *plVar11;
  longlong *plVar12;
  longlong *plVar13;
  undefined1 auVar14 [16];
  int iVar15;
  int iVar17;
  int iVar18;
  undefined1 auVar16 [16];
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  undefined1 auStack_e8 [32];
  undefined **local_c8;
  undefined4 local_c0;
  uint local_b8;
  int local_b4;
  undefined **local_b0;
  undefined4 local_a8;
  int local_a0;
  longlong *local_98;
  undefined8 ****local_90 [2];
  int local_80;
  ulonglong local_78;
  ulonglong local_70;
  
  local_70 = DAT_140006040 ^ (ulonglong)auStack_e8;
  plVar11 = (longlong *)0x0;
  local_c0 = 1;
  local_c8 = geo::Rect::vftable;
  local_b4 = param_1 + 1;
  local_a8 = 2;
  DAT_140006250 = DAT_140006250 + 2;
  local_b0 = geo::Circle::vftable;
  local_b8 = param_1;
  local_a0 = local_b4;
  FUN_1400017a0((longlong *)local_90,param_1);
  uVar9 = param_1 + 3;
  iVar2 = param_1 * 2;
  iVar15 = 0;
  iVar6 = 0;
  if (((0 < (int)uVar9) && (7 < uVar9)) && (1 < DAT_140006000)) {
    uVar8 = uVar9 & 0x80000007;
    if ((int)uVar8 < 0) {
      uVar8 = (uVar8 - 1 | 0xfffffff8) + 1;
    }
    iVar20 = 0;
    iVar21 = 0;
    iVar22 = 0;
    iVar23 = 0;
    iVar15 = 0;
    iVar17 = 0;
    iVar18 = 0;
    iVar19 = 0;
    do {
      auVar14._4_4_ = iVar6 + 1;
      auVar14._0_4_ = iVar6;
      auVar14._8_4_ = iVar6 + 2;
      auVar14._12_4_ = iVar6 + 3;
      auVar14 = pmulld(auVar14,auVar14);
      iVar20 = iVar20 + auVar14._0_4_ + iVar2;
      iVar21 = iVar21 + auVar14._4_4_ + iVar2;
      iVar22 = iVar22 + auVar14._8_4_ + iVar2;
      iVar23 = iVar23 + auVar14._12_4_ + iVar2;
      auVar16._12_4_ = iVar6 + 7;
      auVar16._8_4_ = iVar6 + 6;
      auVar16._4_4_ = iVar6 + 5;
      auVar16._0_4_ = iVar6 + 4;
      auVar14 = pmulld(auVar16,auVar16);
      iVar15 = auVar14._0_4_ + iVar2 + iVar15;
      iVar17 = auVar14._4_4_ + iVar2 + iVar17;
      iVar18 = auVar14._8_4_ + iVar2 + iVar18;
      iVar19 = auVar14._12_4_ + iVar2 + iVar19;
      iVar6 = iVar6 + 8;
    } while (iVar6 < (int)(uVar9 - uVar8));
    iVar15 = iVar20 + iVar15 + iVar22 + iVar18 + iVar21 + iVar17 + iVar23 + iVar19;
  }
  if (iVar6 < (int)uVar9) {
    iVar17 = 0;
    iVar18 = 0;
    if ((int)(uVar9 - iVar6) < 2) {
LAB_1400025f1:
      iVar15 = iVar15 + iVar6 * iVar6 + iVar2;
    }
    else {
      do {
        iVar17 = iVar17 + iVar6 * iVar6 + iVar2;
        iVar18 = iVar18 + (iVar6 + 1) * (iVar6 + 1) + iVar2;
        iVar6 = iVar6 + 2;
      } while (iVar6 < (int)(param_1 + 2));
      if (iVar6 < (int)uVar9) goto LAB_1400025f1;
    }
    iVar15 = iVar15 + iVar17 + iVar18;
  }
  if (iVar15 < 5) {
    iVar15 = 5;
  }
  else if (0x3c < iVar15) {
    iVar15 = 0x3c;
  }
  iVar2 = param_1 * 100;
  if (iVar2 < 0x32) {
    iVar2 = 0x32;
  }
  else if (0xfa < iVar2) {
    iVar2 = 0xfa;
  }
  local_98 = (longlong *)FUN_140002900(0x28);
  if (local_98 == (longlong *)0x0) {
    plVar10 = (longlong *)0x0;
  }
  else {
    local_98[1] = (longlong)"gadget";
    *(undefined4 *)(local_98 + 3) = 0;
    *local_98 = (longlong)Widget::vftable;
    local_98[2] = (longlong)Widget::vftable;
    *(uint *)(local_98 + 4) = param_1;
    *(uint *)((longlong)local_98 + 0x24) = param_1 * 7;
    plVar10 = local_98;
    if (local_98 != (longlong *)0x0) {
      plVar11 = local_98 + 2;
      plVar13 = local_98 + 4;
      plVar12 = local_98 + 3;
      goto LAB_14000269e;
    }
  }
  plVar12 = (longlong *)&DAT_00000008;
  plVar13 = (longlong *)&DAT_00000010;
LAB_14000269e:
  if (*(code **)(*plVar11 + 8) == FUN_140001790) {
    *(int *)plVar12 = (int)*plVar12 + (int)*plVar13 + 2;
    iVar6 = (int)*plVar12;
  }
  else {
    iVar6 = (**(code **)(*plVar11 + 8))(plVar11,2);
  }
  if (*(code **)(*plVar11 + 8) == FUN_140001790) {
    *(int *)plVar12 = (int)*plVar12 + (int)*plVar13 + 3;
    iVar17 = (int)*plVar12;
  }
  else {
    iVar17 = (**(code **)(*plVar11 + 8))(plVar11,3);
  }
  if (*(code **)(*plVar10 + 8) == FUN_140001c70) {
    if ((int)plVar10[4] < 1) {
      _Str = "dead";
    }
    else {
      _Str = (char *)plVar10[1];
    }
  }
  else {
    _Str = (char *)(**(code **)(*plVar10 + 8))(plVar10);
  }
  sVar4 = strlen(_Str);
  iVar18 = *(int *)((longlong)plVar10 + 0x24);
  (**(code **)*plVar11)(plVar11,1);
  if ((code *)local_c8[1] == FUN_140001770) {
    iVar19 = local_b4 * local_b8;
  }
  else {
    iVar19 = (*(code *)local_c8[1])(&local_c8);
  }
  if ((code *)local_b0[1] == FUN_140001760) {
    iVar20 = local_a0 * local_a0 * 3;
  }
  else {
    iVar20 = (*(code *)local_b0[1])(&local_b0);
  }
  iVar21 = FUN_1400019f0(uVar9);
  iVar22 = FUN_140001cd0(param_1);
  iVar23 = FUN_140002020(param_1);
  uVar5 = FUN_1400021c0(param_1);
  iVar3 = FUN_140001920(param_1);
  uVar9 = param_1 * 0x17 + 0x416 +
          iVar20 + iVar3 + iVar21 + iVar22 + iVar23 + (int)uVar5 + iVar19 + iVar15 + iVar2 +
          local_80 + iVar6 + iVar18 + iVar17 + (int)sVar4;
  ppppuVar7 = local_90;
  if (0xf < local_78) {
    ppppuVar7 = local_90[0];
  }
  FUN_1400028a0("%s total=%d live=%d\n",ppppuVar7,(ulonglong)uVar9,(ulonglong)DAT_140006250);
  if (0xf < local_78) {
    ppppuVar7 = local_90[0];
    if ((0xfff < local_78 + 1) &&
       (ppppuVar7 = (undefined8 ****)local_90[0][-1],
       0x1f < (ulonglong)((longlong)local_90[0] + (-8 - (longlong)ppppuVar7)))) {
      pcVar1 = (code *)swi(0x29);
      (*pcVar1)(5);
      pcVar1 = (code *)swi(3);
      uVar5 = (*pcVar1)();
      return uVar5;
    }
    free(ppppuVar7);
  }
  DAT_140006250 = DAT_140006250 - 2;
  return (ulonglong)(uVar9 & 0x7f);
}

