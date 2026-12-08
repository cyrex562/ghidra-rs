
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

uint __cdecl FUN_00402200(uint param_1)

{
  code *pcVar1;
  uint uVar2;
  char *pcVar3;
  char *pcVar4;
  undefined4 ****ppppuVar5;
  uint uVar6;
  int iVar7;
  void *pvVar8;
  int iVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  undefined **local_70;
  undefined4 local_6c;
  uint local_68;
  int local_64;
  undefined **local_60;
  undefined4 local_5c;
  int local_58;
  int local_54;
  void *local_50;
  int *local_4c;
  int *local_48;
  int local_44;
  int local_40;
  int local_3c;
  int local_38;
  int local_34;
  uint local_30;
  undefined4 ****local_2c [4];
  int local_1c;
  uint local_18;
  uint local_14;
  void *local_10;
  undefined1 *puStack_c;
  undefined4 ***local_8;
  
  puStack_c = &LAB_004035cd;
  local_10 = ExceptionList;
  local_14 = DAT_00406040 ^ (uint)(local_2c + 10);
  ExceptionList = &local_10;
  DAT_004061d0 = DAT_004061d0 + 2;
  local_30 = param_1;
  local_6c = 1;
  local_64 = param_1 + 1;
  local_70 = geo::Rect::vftable;
  local_68 = param_1;
  local_5c = 2;
  local_60 = geo::Circle::vftable;
  local_8 = (undefined4 ***)0x0;
  local_58 = local_64;
  FUN_00401820(local_2c,param_1);
  local_3c = param_1 + 4;
  uVar2 = param_1 + 3;
  local_54 = param_1 + uVar2 * 10 + 0x3ee;
  local_38 = param_1 * 2;
  iVar7 = 0;
  iVar9 = 0;
  if (((0 < (int)uVar2) && (7 < uVar2)) && (1 < DAT_004061e8)) {
    uVar6 = uVar2 & 0x80000007;
    if ((int)uVar6 < 0) {
      uVar6 = (uVar6 - 1 | 0xfffffff8) + 1;
    }
    iVar12 = 0;
    iVar13 = 0;
    iVar14 = 0;
    iVar15 = 0;
    iVar16 = 0;
    iVar17 = 0;
    iVar18 = 0;
    iVar19 = 0;
    iVar9 = iVar7;
    do {
      iVar7 = iVar9 + 8;
      auVar10._4_4_ = iVar9 + 1;
      auVar10._0_4_ = iVar9;
      auVar10._8_4_ = iVar9 + 2;
      auVar10._12_4_ = iVar9 + 3;
      auVar10 = pmulld(auVar10,auVar10);
      iVar12 = iVar12 + auVar10._0_4_ + local_38;
      iVar13 = iVar13 + auVar10._4_4_ + local_38;
      iVar14 = iVar14 + auVar10._8_4_ + local_38;
      iVar15 = iVar15 + auVar10._12_4_ + local_38;
      auVar11._4_4_ = iVar9 + 5;
      auVar11._0_4_ = iVar9 + 4;
      auVar11._8_4_ = iVar9 + 6;
      auVar11._12_4_ = iVar9 + 7;
      auVar10 = pmulld(auVar11,auVar11);
      iVar16 = iVar16 + auVar10._0_4_ + local_38;
      iVar17 = iVar17 + auVar10._4_4_ + local_38;
      iVar18 = iVar18 + auVar10._8_4_ + local_38;
      iVar19 = iVar19 + auVar10._12_4_ + local_38;
      iVar9 = iVar7;
    } while (iVar7 < (int)(uVar2 - uVar6));
    iVar9 = iVar12 + iVar16 + iVar14 + iVar18 + iVar13 + iVar17 + iVar15 + iVar19;
  }
  iVar12 = 0;
  local_34 = 0;
  if (iVar7 < (int)(local_30 + 3)) {
    if ((int)((local_30 + 3) - iVar7) < 2) {
LAB_004023a8:
      iVar9 = iVar9 + iVar7 * iVar7 + local_38;
    }
    else {
      do {
        iVar12 = iVar12 + iVar7 * iVar7 + local_38;
        iVar13 = iVar7 + 1;
        iVar7 = iVar7 + 2;
        local_34 = local_34 + iVar13 * iVar13 + local_38;
      } while (iVar7 < (int)(local_30 + 2));
      local_40 = iVar7;
      if (iVar7 < (int)(local_30 + 3)) goto LAB_004023a8;
    }
    iVar9 = iVar9 + iVar12 + local_34;
  }
  if (iVar9 < 5) {
    iVar9 = 5;
  }
  else if (0x3c < iVar9) {
    iVar9 = 0x3c;
  }
  local_44 = local_30 * 100;
  if (local_44 < 0x32) {
    local_44 = 0x32;
  }
  else if (0xfa < local_44) {
    local_44 = 0xfa;
  }
  local_44 = local_44 + iVar9;
  local_50 = (void *)0x0;
  local_4c = (int *)0x0;
  local_48 = (int *)0x0;
  iVar7 = 0;
  local_8._0_1_ = 2;
  if (0 < local_3c) {
    do {
      local_40 = iVar7 * 5;
      if (local_4c == local_48) {
        FUN_00401280(&local_50,local_4c,&local_40);
      }
      else {
        *local_4c = local_40;
        local_4c = local_4c + 1;
      }
      iVar7 = iVar7 + 1;
    } while (iVar7 < local_3c);
  }
  iVar7 = 0;
  uVar2 = (int)local_4c - (int)local_50 >> 2;
  uVar6 = 0;
  local_34 = 0;
  if (uVar2 != 0) {
    do {
      iVar7 = iVar7 + *(int *)((int)local_50 + uVar6 * 4);
      uVar6 = uVar6 + 1;
    } while (uVar6 < uVar2);
    local_34 = iVar7;
  }
  local_8 = (undefined4 ***)CONCAT31(local_8._1_3_,1);
  if (local_50 != (void *)0x0) {
    pvVar8 = local_50;
    if ((0xfff < ((int)local_48 - (int)local_50 & 0xfffffffcU)) &&
       (pvVar8 = *(void **)((int)local_50 + -4), 0x1f < (uint)((int)local_50 + (-4 - (int)pvVar8))))
    goto LAB_00402594;
    FUN_00402630(pvVar8);
  }
  if ((code *)local_70[1] == FUN_004017e0) {
    local_38 = local_64 * local_68;
  }
  else {
    local_38 = FUN_004017e0((int)&local_70);
  }
  if ((code *)local_60[1] == FUN_004017d0) {
    local_3c = local_58 * local_58 * 3;
  }
  else {
    local_3c = FUN_004017d0((int)&local_60);
  }
  iVar12 = FUN_00401ab0(local_30 + 3);
  pcVar3 = FUN_00401d30(local_30);
  pcVar4 = FUN_00402100(local_30);
  iVar7 = FUN_00401f40(local_30);
  iVar9 = FUN_00401940(local_30);
  iVar9 = local_34 + local_44 + local_54 + local_1c + local_3c + local_38 + iVar9 + iVar7;
  iVar7 = local_30 * 0xc;
  ppppuVar5 = local_2c;
  if (0xf < local_18) {
    ppppuVar5 = local_2c[0];
  }
  FUN_004025a0("%s total=%d live=%d\n",(char)ppppuVar5);
  if (0xf < local_18) {
    ppppuVar5 = local_2c[0];
    if ((0xfff < local_18 + 1) &&
       (ppppuVar5 = (undefined4 ****)local_2c[0][-1],
       0x1f < (uint)((int)local_2c[0] + (-4 - (int)ppppuVar5)))) {
LAB_00402594:
      pcVar1 = (code *)swi(0x29);
      (*pcVar1)();
      pcVar1 = (code *)swi(3);
      uVar2 = (*pcVar1)();
      return uVar2;
    }
    FUN_00402630(ppppuVar5);
  }
  DAT_004061d0 = DAT_004061d0 + -2;
  ExceptionList = local_10;
  return (uint)(pcVar3 + iVar12 + (int)pcVar4 + iVar7 + 10 + iVar9) & 0x7f;
}

