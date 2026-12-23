
void FUN_140093880(ulonglong *param_1,longlong param_2,undefined8 *param_3,undefined4 param_4,
                  undefined4 param_5)

{
  byte bVar1;
  short sVar2;
  undefined4 uVar3;
  char *pcVar4;
  uint *puVar5;
  longlong lVar6;
  byte *pbVar7;
  ulonglong *puVar8;
  bool bVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  longlong *plVar14;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  int *piVar15;
  longlong lVar16;
  longlong *plVar17;
  longlong lVar18;
  ulonglong uVar19;
  longlong lVar20;
  undefined4 uVar21;
  longlong lVar22;
  undefined1 *puVar23;
  undefined1 uVar24;
  char cVar25;
  uint uVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  undefined8 *puVar30;
  undefined4 uVar31;
  int iVar32;
  ulonglong *local_f8;
  longlong local_f0;
  longlong *local_e8;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined8 local_d8;
  ulonglong uStack_d0;
  undefined8 local_c8;
  longlong lStack_c0;
  undefined8 local_b8;
  uint *local_b0;
  int local_a8;
  int local_a4;
  uint local_a0;
  int local_9c;
  int local_98;
  int local_94;
  uint local_90;
  int local_8c;
  int local_88;
  uint local_84;
  ulonglong local_80;
  int local_74;
  ulonglong *local_70;
  uint local_64;
  int local_60;
  int local_5c;
  
  lVar20 = *(longlong *)(param_2 + 0x70);
  local_b0 = *(uint **)(lVar20 + 0x18);
  plVar14 = (longlong *)param_1[2];
  puVar30 = param_3;
  uVar31 = param_4;
  if (plVar14 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar14 = FUN_1400119b0((longlong *)param_1);
  }
  uVar3 = *(undefined4 *)(*(longlong *)(param_2 + 0x28) + 0x4c);
  sVar2 = *(short *)(*(longlong *)(*(longlong *)(param_2 + 0x28) + 0x28) + 0x36);
  iVar27 = (int)sVar2;
  iVar29 = *(int *)((longlong)param_1 + 0x44);
  local_74 = iVar29 + -1;
  *(int *)((longlong)param_1 + 0x44) = local_74;
  local_d8 = 0;
  local_b8 = 0;
  local_e0 = param_5;
  local_84 = *(uint *)(lVar20 + 0x58);
  local_80 = (ulonglong)local_84;
  local_c8 = (ulonglong)local_84 << 0x20;
  local_a0 = local_84 + 2;
  uStack_d0 = (ulonglong)local_a0 << 0x20;
  local_84 = local_84 + 3;
  lStack_c0 = (ulonglong)local_84 << 0x20;
  local_f8 = param_1;
  local_f0 = lVar20;
  local_e8 = plVar14;
  local_dc = param_4;
  local_70 = param_1;
  if (*(char *)(lVar20 + 0x21) == 'Z') {
    if (*(int *)(lVar20 + 0x84) == 0) {
      lVar22 = lVar20;
      do {
        pcVar4 = *(char **)(*(longlong *)(lVar22 + 0x50) + 0x38);
        if ((((pcVar4 == "lag") || (pcVar4 == "lead")) || (pcVar4 == "nth_value")) ||
           (pcVar4 == "first_value")) goto LAB_140093a11;
        lVar22 = *(longlong *)(lVar22 + 0x40);
      } while (lVar22 != 0);
      uVar21 = 1;
      if (*(char *)(lVar20 + 0x22) != 'X') goto LAB_140093a0e;
      if (*(char *)(lVar20 + 0x20) != 'Y') {
        bVar9 = FUN_1400ab1a0((longlong *)param_1,*(byte **)(lVar20 + 0x30),"first_value",0);
        uVar21 = 3;
        iVar28 = (int)CONCAT71(extraout_var_00,bVar9);
        goto joined_r0x000140093a0c;
      }
    }
  }
  else {
    uVar21 = 2;
    if (*(char *)(lVar20 + 0x21) == 'V') {
      if (*(char *)(lVar20 + 0x20) != 'Y') {
        bVar9 = FUN_1400ab1a0((longlong *)param_1,*(byte **)(lVar20 + 0x28),puVar30,uVar31);
        uVar21 = 1;
        iVar28 = (int)CONCAT71(extraout_var,bVar9);
joined_r0x000140093a0c:
        if (iVar28 != 0) goto LAB_140093a0e;
      }
    }
    else {
LAB_140093a0e:
      local_d8 = CONCAT44(uVar21,(undefined4)local_d8);
    }
  }
LAB_140093a11:
  iVar28 = (int)local_70[7];
  uVar26 = iVar28 + iVar27 + 2;
  *(uint *)(local_70 + 7) = uVar26;
  uStack_d0 = CONCAT44(uStack_d0._4_4_,uVar26);
  if (*(char *)(lVar20 + 0x21) == 'X') {
LAB_140093a38:
    uVar10 = iVar28 + iVar27 + 3;
    *(uint *)(local_70 + 7) = uVar10;
    local_90 = uVar10;
  }
  else {
    uVar10 = uVar26;
    local_90 = 0;
    if (*(char *)(lVar20 + 0x21) == 'V') goto LAB_140093a38;
  }
  if (*(char *)(lVar20 + 0x22) == 'X') {
LAB_140093a61:
    uVar10 = uVar10 + 1;
    *(uint *)(local_70 + 7) = uVar10;
    local_64 = uVar10;
  }
  else {
    local_64 = 0;
    if (*(char *)(lVar20 + 0x22) == 'V') goto LAB_140093a61;
  }
  iVar32 = iVar28 + 1;
  local_a4 = 0;
  local_9c = 0;
  local_98 = 0;
  local_5c = 0;
  local_8c = 0;
  if (*(char *)(lVar20 + 0x20) != 'L') {
    if (local_b0 == (uint *)0x0) {
      uVar12 = 0;
    }
    else {
      uVar12 = *local_b0;
    }
    local_8c = *(int *)(lVar20 + 0x78) + iVar32;
    if (*(int **)(lVar20 + 0x10) != (int *)0x0) {
      local_8c = local_8c + **(int **)(lVar20 + 0x10);
    }
    local_5c = uVar10 + 1;
    local_98 = uVar10 + uVar12 + 1;
    local_c8 = CONCAT44(local_c8._4_4_,local_98);
    iVar11 = uVar10 + uVar12 + uVar12;
    local_9c = uVar12 + uVar10 + uVar12 + 1;
    lStack_c0 = CONCAT44(lStack_c0._4_4_,local_9c);
    local_a4 = uVar12 + iVar11 + 1;
    local_b8 = CONCAT44(local_b8._4_4_,local_a4);
    *(uint *)(local_70 + 7) = uVar12 * 2 + iVar11;
  }
  if (0 < sVar2) {
    iVar11 = 0;
    do {
      iVar13 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar13;
      if (iVar13 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar13 + 1;
        lVar16 = plVar14[0x12];
        *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x5c;
        *(undefined4 *)(lVar16 + 4 + lVar22 * 0x18) = uVar3;
        *(int *)(lVar16 + 8 + lVar22 * 0x18) = iVar11;
        *(int *)(lVar16 + 0xc + lVar22 * 0x18) = iVar32 + iVar11;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0x5c,uVar3,iVar11,iVar32 + iVar11);
      }
      iVar11 = iVar11 + 1;
    } while (iVar27 != iVar11);
  }
  iVar11 = iVar28 + iVar27 + 1;
  iVar28 = (int)plVar14[0x13];
  lVar22 = (longlong)iVar28;
  if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar28 + 1;
    lVar16 = plVar14[0x12];
    *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x5f;
    *(int *)(lVar16 + 4 + lVar22 * 0x18) = iVar32;
    *(int *)(lVar16 + 8 + lVar22 * 0x18) = iVar27;
    *(int *)(lVar16 + 0xc + lVar22 * 0x18) = iVar11;
    *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar14,0x5f,iVar32,iVar27,iVar11);
  }
  puVar8 = local_70;
  puVar5 = *(uint **)(lVar20 + 0x10);
  if (puVar5 == (uint *)0x0) {
    local_60 = 0;
    local_88 = 0;
  }
  else {
    uVar10 = *puVar5;
    iVar32 = iVar32 + *(int *)(lVar20 + 0x78);
    piVar15 = (int *)FUN_140091270(local_70,puVar5,0,0);
    local_60 = (int)puVar8[7] + 1;
    *(int *)(puVar8 + 7) = local_60;
    uVar31 = *(undefined4 *)(lVar20 + 0x6c);
    iVar27 = (int)plVar14[0x13];
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      lVar16 = (longlong)iVar27;
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar22 = plVar14[0x12];
      *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0x58;
      *(int *)(lVar22 + 4 + lVar16 * 0x18) = iVar32;
      *(undefined4 *)(lVar22 + 8 + lVar16 * 0x18) = uVar31;
      *(uint *)(lVar22 + 0xc + lVar16 * 0x18) = uVar10;
      *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      iVar27 = FUN_1400535b0((longlong)plVar14,0x58,iVar32,uVar31,uVar10);
    }
    if (*(char *)(*plVar14 + 99) == '\0') {
      lVar22 = plVar14[0x12];
      lVar16 = plVar14[0x13];
      *(undefined1 *)(lVar22 + -0x17 + (longlong)(int)lVar16 * 0x18) = 0xf7;
      *(int **)(lVar22 + -8 + (longlong)(int)lVar16 * 0x18) = piVar15;
    }
    else if (*(longlong *)(*plVar14 + 0x300) == 0) {
      FUN_14002fee0(piVar15);
    }
    iVar28 = iVar27 + 2;
    iVar13 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar13;
    if (iVar13 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar13 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x10;
      *(int *)(lVar16 + 4 + lVar22 * 0x18) = iVar28;
      *(int *)(lVar16 + 8 + lVar22 * 0x18) = iVar27 + 4;
      *(int *)(lVar16 + 0xc + lVar22 * 0x18) = iVar28;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x10,iVar28,iVar27 + 4,iVar28);
    }
    local_88 = (int)plVar14[0x13];
    if (local_88 < *(int *)((longlong)plVar14 + 0x9c)) {
      lVar16 = (longlong)local_88;
      *(int *)(plVar14 + 0x13) = local_88 + 1;
      lVar22 = plVar14[0x12];
      *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0xc;
      *(int *)(lVar22 + 4 + lVar16 * 0x18) = local_60;
      puVar30 = (undefined8 *)(lVar22 + 8 + lVar16 * 0x18);
      *puVar30 = 0;
      puVar30[1] = 0;
    }
    else {
      local_88 = FUN_1400535b0((longlong)plVar14,0xc,local_60,0,0);
    }
    uVar31 = *(undefined4 *)(lVar20 + 0x6c);
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x4e;
      *(int *)(lVar16 + 4 + lVar22 * 0x18) = iVar32;
      *(undefined4 *)(lVar16 + 8 + lVar22 * 0x18) = uVar31;
      *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar10 - 1;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x4e,iVar32,uVar31,uVar10 - 1);
    }
  }
  iVar28 = (int)local_80 + 1;
  iVar27 = (int)plVar14[0x13];
  lVar22 = (longlong)iVar27;
  if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar27 + 1;
    lVar16 = plVar14[0x12];
    *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x7d;
    *(int *)(lVar16 + 4 + lVar22 * 0x18) = iVar28;
    *(uint *)(lVar16 + 8 + lVar22 * 0x18) = uVar26;
    *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
    *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar14,0x7d,iVar28,uVar26,0);
  }
  iVar27 = (int)plVar14[0x13];
  lVar22 = (longlong)iVar27;
  if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar27 + 1;
    lVar16 = plVar14[0x12];
    *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x7e;
    *(int *)(lVar16 + 4 + lVar22 * 0x18) = iVar28;
    *(int *)(lVar16 + 8 + lVar22 * 0x18) = iVar11;
    *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar26;
    *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar14,0x7e,iVar28,iVar11,uVar26);
  }
  puVar8 = local_70;
  uVar31 = *(undefined4 *)(lVar20 + 0x80);
  local_94 = (int)plVar14[0x13];
  local_a8 = iVar28;
  if (local_94 < *(int *)((longlong)plVar14 + 0x9c)) {
    lVar16 = (longlong)local_94;
    *(int *)(plVar14 + 0x13) = local_94 + 1;
    lVar22 = plVar14[0x12];
    *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0x34;
    *(undefined4 *)(lVar22 + 4 + lVar16 * 0x18) = uVar31;
    *(undefined4 *)(lVar22 + 8 + lVar16 * 0x18) = 0;
    *(uint *)(lVar22 + 0xc + lVar16 * 0x18) = uVar26;
    *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
  }
  else {
    local_94 = FUN_1400535b0((longlong)plVar14,0x34,uVar31,0,uVar26);
  }
  plVar17 = (longlong *)puVar8[2];
  if (plVar17 == (longlong *)0x0) {
    if ((puVar8[0x14] == 0) && ((*(byte *)(*puVar8 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)puVar8 + 0x23) = 1;
    }
    plVar17 = FUN_1400119b0((longlong *)puVar8);
  }
  iVar27 = 0;
  lVar22 = lVar20;
  do {
    lVar16 = *(longlong *)(lVar22 + 0x50);
    uVar31 = *(undefined4 *)(lVar22 + 0x5c);
    iVar28 = (int)plVar17[0x13];
    lVar18 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar17 + 0x9c)) {
      *(int *)(plVar17 + 0x13) = iVar28 + 1;
      lVar6 = plVar17[0x12];
      *(undefined8 *)(lVar6 + lVar18 * 0x18) = 0x49;
      *(undefined4 *)(lVar6 + 8 + lVar18 * 0x18) = uVar31;
      *(undefined4 *)(lVar6 + 0xc + lVar18 * 0x18) = 0;
      *(undefined8 *)(lVar6 + 0x10 + lVar18 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar17,0x49,0,uVar31,0);
    }
    piVar15 = *(int **)(*(longlong *)(lVar22 + 0x70) + 0x20);
    if (piVar15 == (int *)0x0) {
      iVar28 = 0;
    }
    else {
      iVar28 = *piVar15;
    }
    if (iVar28 < iVar27) {
      iVar28 = iVar27;
    }
    iVar27 = iVar28;
    if (*(int *)(lVar20 + 0x84) == 0) {
      if ((*(char **)(lVar16 + 0x38) == "nth_value") || (*(char **)(lVar16 + 0x38) == "first_value")
         ) {
        uVar31 = *(undefined4 *)(lVar22 + 0x68);
        iVar28 = (int)plVar17[0x13];
        lVar18 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar17 + 0x9c)) {
          *(int *)(plVar17 + 0x13) = iVar28 + 1;
          lVar6 = plVar17[0x12];
          *(undefined8 *)(lVar6 + lVar18 * 0x18) = 0x46;
          *(undefined4 *)(lVar6 + 8 + lVar18 * 0x18) = uVar31;
          *(undefined4 *)(lVar6 + 0xc + lVar18 * 0x18) = 0;
          *(undefined8 *)(lVar6 + 0x10 + lVar18 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar17,0x46,0,uVar31,0);
        }
        iVar32 = *(int *)(lVar22 + 0x68) + 1;
        iVar28 = (int)plVar17[0x13];
        lVar18 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar17 + 0x9c)) {
          *(int *)(plVar17 + 0x13) = iVar28 + 1;
          lVar6 = plVar17[0x12];
          *(undefined8 *)(lVar6 + lVar18 * 0x18) = 0x46;
          *(int *)(lVar6 + 8 + lVar18 * 0x18) = iVar32;
          *(undefined4 *)(lVar6 + 0xc + lVar18 * 0x18) = 0;
          *(undefined8 *)(lVar6 + 0x10 + lVar18 * 0x18) = 0;
          goto LAB_1400940e5;
        }
        FUN_1400535b0((longlong)plVar17,0x46,0,iVar32,0);
        bVar1 = *(byte *)(lVar16 + 5);
      }
      else {
LAB_1400940e5:
        bVar1 = *(byte *)(lVar16 + 5);
      }
      if (((bVar1 & 0x10) != 0) && (iVar28 = *(int *)(lVar22 + 100), iVar28 != 0)) {
        iVar32 = (int)plVar17[0x13];
        lVar16 = (longlong)iVar32;
        if (iVar32 < *(int *)((longlong)plVar17 + 0x9c)) {
          *(int *)(plVar17 + 0x13) = iVar32 + 1;
          lVar18 = plVar17[0x12];
          *(undefined4 *)(lVar18 + lVar16 * 0x18) = 0x90;
          *(int *)(lVar18 + 4 + lVar16 * 0x18) = iVar28;
          puVar30 = (undefined8 *)(lVar18 + 8 + lVar16 * 0x18);
          *puVar30 = 0;
          puVar30[1] = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar17,0x90,iVar28,0,0);
        }
        iVar32 = *(int *)(lVar22 + 0x68) + 1;
        iVar28 = (int)plVar17[0x13];
        lVar16 = (longlong)iVar28;
        if (iVar28 < *(int *)((longlong)plVar17 + 0x9c)) {
          *(int *)(plVar17 + 0x13) = iVar28 + 1;
          lVar18 = plVar17[0x12];
          *(undefined8 *)(lVar18 + lVar16 * 0x18) = 0x46;
          *(int *)(lVar18 + 8 + lVar16 * 0x18) = iVar32;
          *(undefined4 *)(lVar18 + 0xc + lVar16 * 0x18) = 0;
          *(undefined8 *)(lVar18 + 0x10 + lVar16 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar17,0x46,0,iVar32,0);
        }
      }
    }
    uVar10 = local_64;
    puVar8 = local_70;
    uVar26 = local_90;
    lVar22 = *(longlong *)(lVar22 + 0x40);
  } while (lVar22 != 0);
  uVar19 = local_70[7];
  *(int *)(local_70 + 7) = iVar27 + (int)uVar19;
  local_d8 = CONCAT44(local_d8._4_4_,(int)uVar19 + 1);
  if (local_90 != 0) {
    if (local_70[2] != 0) {
      pbVar7 = *(byte **)(lVar20 + 0x28);
      uVar19 = FUN_140074a40(local_70,pbVar7,(ulonglong)local_90);
      uVar12 = (uint)uVar19;
      if (uVar12 != uVar26) {
        if ((pbVar7 == (byte *)0x0) || (uVar24 = 0x4e, (pbVar7[6] & 0x20) == 0)) {
          uVar24 = 0x4f;
        }
        uVar19 = puVar8[2];
        iVar27 = *(int *)(uVar19 + 0x98);
        lVar22 = (longlong)iVar27;
        if (iVar27 < *(int *)(uVar19 + 0x9c)) {
          *(int *)(uVar19 + 0x98) = iVar27 + 1;
          lVar16 = *(longlong *)(uVar19 + 0x90);
          *(undefined1 *)(lVar16 + lVar22 * 0x18) = uVar24;
          *(undefined2 *)(lVar16 + 2 + lVar22 * 0x18) = 0;
          *(uint *)(lVar16 + 4 + lVar22 * 0x18) = uVar12;
          *(uint *)(lVar16 + 8 + lVar22 * 0x18) = uVar26;
          *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
          *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
          *(undefined1 *)(lVar16 + 1 + lVar22 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(uVar19,uVar24,uVar12,uVar26,0);
        }
      }
    }
    FUN_1400ab230((longlong *)puVar8,uVar26,(uint)(*(char *)(lVar20 + 0x20) == 'Y') * 3);
  }
  if (uVar10 != 0) {
    if (puVar8[2] != 0) {
      pbVar7 = *(byte **)(lVar20 + 0x30);
      uVar19 = FUN_140074a40(puVar8,pbVar7,(ulonglong)uVar10);
      uVar12 = (uint)uVar19;
      if (uVar12 != uVar10) {
        if ((pbVar7 == (byte *)0x0) || (uVar24 = 0x4e, (pbVar7[6] & 0x20) == 0)) {
          uVar24 = 0x4f;
        }
        uVar19 = puVar8[2];
        iVar27 = *(int *)(uVar19 + 0x98);
        lVar22 = (longlong)iVar27;
        if (iVar27 < *(int *)(uVar19 + 0x9c)) {
          *(int *)(uVar19 + 0x98) = iVar27 + 1;
          lVar16 = *(longlong *)(uVar19 + 0x90);
          *(undefined1 *)(lVar16 + lVar22 * 0x18) = uVar24;
          *(undefined2 *)(lVar16 + 2 + lVar22 * 0x18) = 0;
          *(uint *)(lVar16 + 4 + lVar22 * 0x18) = uVar12;
          *(uint *)(lVar16 + 8 + lVar22 * 0x18) = uVar10;
          *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
          *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
          *(undefined1 *)(lVar16 + 1 + lVar22 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(uVar19,uVar24,uVar12,uVar10,0);
        }
      }
    }
    FUN_1400ab230((longlong *)puVar8,uVar10,(uint)(*(char *)(lVar20 + 0x20) == 'Y') * 3 + 1);
  }
  if (*(char *)(lVar20 + 0x20) == 'Y') {
LAB_140094562:
    cVar25 = *(char *)(lVar20 + 0x21);
  }
  else {
    cVar25 = *(char *)(lVar20 + 0x21);
    if ((uVar26 != 0) && (cVar25 == *(char *)(lVar20 + 0x22))) {
      cVar25 = (cVar25 == 'V') * '\x02' + '7';
      iVar27 = (int)plVar14[0x13];
      if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
        lVar16 = (longlong)iVar27;
        *(int *)(plVar14 + 0x13) = iVar27 + 1;
        lVar22 = plVar14[0x12];
        *(char *)(lVar22 + lVar16 * 0x18) = cVar25;
        *(undefined2 *)(lVar22 + 2 + lVar16 * 0x18) = 0;
        *(uint *)(lVar22 + 4 + lVar16 * 0x18) = uVar26;
        *(undefined4 *)(lVar22 + 8 + lVar16 * 0x18) = 0;
        *(uint *)(lVar22 + 0xc + lVar16 * 0x18) = uVar10;
        *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
        *(undefined1 *)(lVar22 + 1 + lVar16 * 0x18) = 0;
      }
      else {
        iVar27 = FUN_1400535b0((longlong)plVar14,cVar25,uVar26,0,uVar10);
      }
      FUN_1400ab590(&local_f8,0);
      iVar28 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar16 = plVar14[0x12];
        *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x26;
        *(int *)(lVar16 + 4 + lVar22 * 0x18) = (int)local_80;
        *(undefined8 *)(lVar16 + 8 + lVar22 * 0x18) = 1;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0x26,(int)local_80,1,0);
      }
      FUN_1400abae0(&local_f8);
      iVar28 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar16 = plVar14[0x12];
        *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x90;
        *(int *)(lVar16 + 4 + lVar22 * 0x18) = (int)local_80;
        puVar30 = (undefined8 *)(lVar16 + 8 + lVar22 * 0x18);
        *puVar30 = 0;
        puVar30[1] = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0x90,(int)local_80,0,0);
      }
      iVar28 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar16 = plVar14[0x12];
        *(undefined8 *)(lVar16 + lVar22 * 0x18) = 0xb;
        *(int *)(lVar16 + 8 + lVar22 * 0x18) = local_74;
        *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0xb,0,local_74,0);
      }
      if (*(char *)(*plVar14 + 99) == '\0') {
        iVar28 = (int)plVar14[0x13] + -1;
        if (-1 < iVar27) {
          iVar28 = iVar27;
        }
        puVar23 = (undefined1 *)((longlong)iVar28 * 0x18 + plVar14[0x12]);
      }
      else {
        puVar23 = &DAT_14011eb68;
      }
      *(int *)(puVar23 + 8) = (int)plVar14[0x13];
      goto LAB_140094562;
    }
  }
  puVar5 = local_b0;
  if (((cVar25 == 'V') && (uVar10 != 0)) && (*(char *)(lVar20 + 0x20) != 'Y')) {
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x6b;
      *(uint *)(lVar16 + 4 + lVar22 * 0x18) = uVar26;
      *(uint *)(lVar16 + 8 + lVar22 * 0x18) = uVar10;
      *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar26;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      goto LAB_1400945bb;
    }
    FUN_1400535b0((longlong)plVar14,0x6b,uVar26,uVar10,uVar26);
    cVar25 = *(char *)(lVar20 + 0x21);
  }
  else {
LAB_1400945bb:
    cVar25 = *(char *)(lVar20 + 0x21);
  }
  if (cVar25 != 'Z') {
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x26;
      *(uint *)(lVar16 + 4 + lVar22 * 0x18) = local_a0;
      *(undefined8 *)(lVar16 + 8 + lVar22 * 0x18) = 1;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x26,local_a0,1,0);
    }
  }
  iVar27 = (int)plVar14[0x13];
  lVar22 = (longlong)iVar27;
  if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar27 + 1;
    lVar16 = plVar14[0x12];
    *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x26;
    *(int *)(lVar16 + 4 + lVar22 * 0x18) = (int)local_80;
    *(undefined8 *)(lVar16 + 8 + lVar22 * 0x18) = 1;
    *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar14,0x26,(int)local_80,1,0);
  }
  iVar27 = (int)plVar14[0x13];
  lVar22 = (longlong)iVar27;
  if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar27 + 1;
    lVar16 = plVar14[0x12];
    *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x26;
    *(uint *)(lVar16 + 4 + lVar22 * 0x18) = local_84;
    *(undefined8 *)(lVar16 + 8 + lVar22 * 0x18) = 1;
    *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar14,0x26,local_84,1,0);
  }
  if (puVar5 != (uint *)0x0 && local_5c != 0) {
    uVar12 = *puVar5;
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x4e;
      *(int *)(lVar16 + 4 + lVar22 * 0x18) = local_8c;
      *(int *)(lVar16 + 8 + lVar22 * 0x18) = local_5c;
      *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar12 - 1;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x4e,local_8c,local_5c,uVar12 - 1);
    }
    uVar12 = *puVar5;
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x4e;
      *(int *)(lVar16 + 4 + lVar22 * 0x18) = local_5c;
      *(int *)(lVar16 + 8 + lVar22 * 0x18) = local_98;
      *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar12 - 1;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x4e,local_5c,local_98,uVar12 - 1);
    }
    uVar12 = *puVar5;
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x4e;
      *(int *)(lVar16 + 4 + lVar22 * 0x18) = local_5c;
      *(int *)(lVar16 + 8 + lVar22 * 0x18) = local_9c;
      *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar12 - 1;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x4e,local_5c,local_9c,uVar12 - 1);
    }
    uVar12 = *puVar5;
    iVar27 = (int)plVar14[0x13];
    lVar22 = (longlong)iVar27;
    if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar27 + 1;
      lVar16 = plVar14[0x12];
      *(undefined4 *)(lVar16 + lVar22 * 0x18) = 0x4e;
      *(int *)(lVar16 + 4 + lVar22 * 0x18) = local_5c;
      *(int *)(lVar16 + 8 + lVar22 * 0x18) = local_a4;
      *(uint *)(lVar16 + 0xc + lVar22 * 0x18) = uVar12 - 1;
      *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x4e,local_5c,local_a4,uVar12 - 1);
    }
  }
  iVar27 = (int)plVar14[0x13];
  lVar22 = (longlong)iVar27;
  if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar27 + 1;
    lVar16 = plVar14[0x12];
    *(undefined8 *)(lVar16 + lVar22 * 0x18) = 0xb;
    *(int *)(lVar16 + 8 + lVar22 * 0x18) = local_74;
    *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
    *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar14,0xb,0,local_74,0);
  }
  if (*(char *)(*plVar14 + 99) == '\0') {
    iVar27 = (int)plVar14[0x13] + -1;
    if (-1 < local_94) {
      iVar27 = local_94;
    }
    puVar23 = (undefined1 *)((longlong)iVar27 * 0x18 + plVar14[0x12]);
  }
  else {
    puVar23 = &DAT_14011eb68;
  }
  *(int *)(puVar23 + 8) = (int)plVar14[0x13];
  if (local_5c != 0) {
    FUN_1400acc90(puVar8,puVar5,local_8c,local_5c,local_74);
  }
  if (*(char *)(lVar20 + 0x21) == 'V') {
    FUN_1400aceb0(&local_f8,3,0,0);
    if (*(char *)(lVar20 + 0x22) != 'Z') {
      if (*(char *)(lVar20 + 0x20) != 'Y') goto LAB_140094b53;
      iVar27 = *(int *)((longlong)puVar8 + 0x44);
      *(int *)((longlong)puVar8 + 0x44) = iVar27 + -1;
      uVar31 = (undefined4)plVar14[0x13];
      FUN_1400ad7a0(&local_f8,0x39,(int)local_80,uVar10,local_84,iVar27 + -1);
      FUN_1400aceb0(&local_f8,2,uVar26,0);
      iVar28 = 1;
      uVar10 = 0;
LAB_140094ace:
      FUN_1400aceb0(&local_f8,iVar28,uVar10,0);
      iVar28 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar16 = plVar14[0x12];
        *(undefined8 *)(lVar16 + lVar22 * 0x18) = 0xb;
        *(undefined4 *)(lVar16 + 8 + lVar22 * 0x18) = uVar31;
        *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0xb,0,uVar31,0);
      }
      plVar17 = (longlong *)plVar14[3];
      if (*(int *)((longlong)plVar17 + 0x44) + (int)plVar17[9] < 0) {
        FUN_14007fcb0(plVar17,(longlong)plVar14,-iVar27);
      }
      else {
        *(int *)(plVar17[10] + (longlong)-iVar27 * 4) = (int)plVar14[0x13];
      }
    }
  }
  else {
    if (*(char *)(lVar20 + 0x22) == 'X') {
      if (*(char *)(lVar20 + 0x21) != 'X') {
        FUN_1400aceb0(&local_f8,3,uVar10,0);
        goto LAB_140094b44;
      }
      cVar25 = *(char *)(lVar20 + 0x20);
      FUN_1400aceb0(&local_f8,3,local_64,0);
      if (cVar25 != 'Y') goto LAB_140094b44;
      FUN_1400aceb0(&local_f8,2,uVar26,0);
      iVar27 = 1;
      uVar10 = 0;
    }
    else {
      FUN_1400aceb0(&local_f8,3,0,0);
      if (*(char *)(lVar20 + 0x22) == 'Z') goto LAB_140094b6e;
      if (*(char *)(lVar20 + 0x20) == 'Y') {
        if (uVar10 != 0) {
          uVar31 = (undefined4)plVar14[0x13];
          iVar27 = *(int *)((longlong)puVar8 + 0x44);
          *(int *)((longlong)puVar8 + 0x44) = iVar27 + -1;
          FUN_1400ad7a0(&local_f8,0x39,(int)local_80,uVar10,local_84,iVar27 + -1);
          FUN_1400aceb0(&local_f8,1,0,0);
          iVar28 = 2;
          uVar10 = uVar26;
          goto LAB_140094ace;
        }
      }
      else if (uVar10 != 0) {
        iVar27 = (int)plVar14[0x13];
        if (iVar27 < *(int *)((longlong)plVar14 + 0x9c)) {
          lVar16 = (longlong)iVar27;
          *(int *)(plVar14 + 0x13) = iVar27 + 1;
          lVar22 = plVar14[0x12];
          *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0x31;
          *(uint *)(lVar22 + 4 + lVar16 * 0x18) = uVar10;
          *(undefined8 *)(lVar22 + 8 + lVar16 * 0x18) = 0x100000000;
          *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
        }
        else {
          iVar27 = FUN_1400535b0((longlong)plVar14,0x31,uVar10,0,1);
        }
        FUN_1400aceb0(&local_f8,1,0,0);
        FUN_1400aceb0(&local_f8,2,uVar26,0);
        if (*(char *)(*plVar14 + 99) == '\0') {
          iVar28 = (int)plVar14[0x13] + -1;
          if (-1 < iVar27) {
            iVar28 = iVar27;
          }
          puVar23 = (undefined1 *)((longlong)iVar28 * 0x18 + plVar14[0x12]);
        }
        else {
          puVar23 = &DAT_14011eb68;
        }
        *(int *)(puVar23 + 8) = (int)plVar14[0x13];
        goto LAB_140094b6e;
      }
LAB_140094b44:
      uVar10 = 0;
LAB_140094b53:
      FUN_1400aceb0(&local_f8,1,uVar10,0);
      iVar27 = 2;
      uVar10 = uVar26;
    }
    FUN_1400aceb0(&local_f8,iVar27,uVar10,0);
  }
LAB_140094b6e:
  plVar17 = (longlong *)plVar14[3];
  iVar29 = -iVar29;
  if (*(int *)((longlong)plVar17 + 0x44) + (int)plVar17[9] < 0) {
    FUN_14007fcb0(plVar17,(longlong)plVar14,iVar29);
  }
  else {
    *(int *)(plVar17[10] + (longlong)iVar29 * 4) = (int)plVar14[0x13];
  }
  FUN_140096800(param_3);
  iVar29 = (int)plVar14[0x13];
  if (*(longlong *)(lVar20 + 0x10) == 0) {
    iVar27 = 0;
  }
  else {
    if (iVar29 < *(int *)((longlong)plVar14 + 0x9c)) {
      lVar16 = (longlong)iVar29;
      *(int *)(plVar14 + 0x13) = iVar29 + 1;
      lVar22 = plVar14[0x12];
      *(undefined8 *)(lVar22 + lVar16 * 0x18) = 0x46;
      *(int *)(lVar22 + 8 + lVar16 * 0x18) = local_60;
      *(undefined4 *)(lVar22 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
      iVar27 = iVar29;
    }
    else {
      iVar27 = FUN_1400535b0((longlong)plVar14,0x46,0,local_60,0);
    }
    iVar29 = (int)plVar14[0x13];
    if (*(char *)(*plVar14 + 99) == '\0') {
      iVar28 = iVar29 + -1;
      if (-1 < local_88) {
        iVar28 = local_88;
      }
      puVar23 = (undefined1 *)((longlong)iVar28 * 0x18 + plVar14[0x12]);
    }
    else {
      puVar23 = &DAT_14011eb68;
    }
    *(int *)(puVar23 + 8) = iVar29;
  }
  uStack_d0 = uStack_d0 & 0xffffffff00000000;
  if (iVar29 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar29 + 1;
    lVar22 = plVar14[0x12];
    lVar16 = (longlong)iVar29;
    *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0x26;
    *(int *)(lVar22 + 4 + lVar16 * 0x18) = local_a8;
    puVar30 = (undefined8 *)(lVar22 + 8 + lVar16 * 0x18);
    *puVar30 = 0;
    puVar30[1] = 0;
  }
  else {
    iVar29 = FUN_1400535b0((longlong)plVar14,0x26,local_a8,0,0);
  }
  cVar25 = *(char *)(lVar20 + 0x21);
  if (*(char *)(lVar20 + 0x22) != 'X') {
    FUN_1400aceb0(&local_f8,3,0,0);
    if (cVar25 == 'V') {
      if (*(char *)(lVar20 + 0x20) == 'Y') {
        uVar31 = (undefined4)plVar14[0x13];
        iVar28 = FUN_1400aceb0(&local_f8,2,uVar26,1);
        iVar32 = FUN_1400aceb0(&local_f8,1,0,1);
      }
      else {
        uVar31 = (undefined4)plVar14[0x13];
        if (*(char *)(lVar20 + 0x22) == 'Z') {
          iVar32 = FUN_1400aceb0(&local_f8,1,local_90,1);
          uVar26 = 0;
        }
        else {
          iVar32 = FUN_1400aceb0(&local_f8,1,local_64,1);
          uVar26 = local_90;
        }
        iVar28 = FUN_1400aceb0(&local_f8,2,uVar26,1);
      }
      iVar11 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar11;
      if (iVar11 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar11 + 1;
        lVar16 = plVar14[0x12];
        *(undefined8 *)(lVar16 + lVar22 * 0x18) = 0xb;
        *(undefined4 *)(lVar16 + 8 + lVar22 * 0x18) = uVar31;
        *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0xb,0,uVar31,0);
      }
      iVar11 = (int)plVar14[0x13];
      if (*(char *)(*plVar14 + 99) == '\0') {
        iVar13 = iVar11 + -1;
        if (-1 < iVar28) {
          iVar13 = iVar28;
        }
        puVar23 = (undefined1 *)((longlong)iVar13 * 0x18 + plVar14[0x12]);
      }
      else {
        puVar23 = &DAT_14011eb68;
      }
      *(int *)(puVar23 + 8) = iVar11;
      iVar13 = FUN_1400aceb0(&local_f8,1,0,1);
      iVar28 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar16 = plVar14[0x12];
        *(undefined8 *)(lVar16 + lVar22 * 0x18) = 0xb;
        *(int *)(lVar16 + 8 + lVar22 * 0x18) = iVar11;
        *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0xb,0,iVar11,0);
      }
      iVar28 = (int)plVar14[0x13];
      cVar25 = *(char *)(*plVar14 + 99);
      if (cVar25 == '\0') {
        if (iVar32 < 0) {
          iVar32 = iVar28 + -1;
        }
        lVar22 = plVar14[0x12];
        *(int *)(lVar22 + 8 + (longlong)iVar32 * 0x18) = iVar28;
        if (iVar13 < 0) {
          iVar13 = iVar28 + -1;
        }
        puVar23 = (undefined1 *)(lVar22 + (longlong)iVar13 * 0x18);
      }
      else {
        puVar23 = &DAT_14011eb68;
        DAT_14011eb70 = iVar28;
      }
    }
    else {
      lVar22 = plVar14[0x13];
      iVar28 = FUN_1400aceb0(&local_f8,1,0,1);
      local_70 = (ulonglong *)CONCAT44(local_70._4_4_,iVar28);
      FUN_1400aceb0(&local_f8,2,uVar26,0);
      iVar28 = (int)plVar14[0x13];
      lVar16 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar18 = plVar14[0x12];
        *(undefined8 *)(lVar18 + lVar16 * 0x18) = 0xb;
        *(int *)(lVar18 + 8 + lVar16 * 0x18) = (int)lVar22;
        *(undefined4 *)(lVar18 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar18 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0xb,0,(int)lVar22,0);
      }
      iVar28 = (int)plVar14[0x13];
      cVar25 = *(char *)(*plVar14 + 99);
      if (cVar25 == '\0') {
        iVar32 = iVar28 + -1;
        if (-1 < (int)local_70) {
          iVar32 = (int)local_70;
        }
        puVar23 = (undefined1 *)((longlong)iVar32 * 0x18 + plVar14[0x12]);
      }
      else {
        puVar23 = &DAT_14011eb68;
      }
    }
    *(int *)(puVar23 + 8) = iVar28;
    lVar22 = local_c8;
    goto joined_r0x000140095115;
  }
  if (cVar25 == 'X') {
    cVar25 = *(char *)(lVar20 + 0x20);
    FUN_1400aceb0(&local_f8,3,local_64,0);
    if (cVar25 == 'Y') {
      iVar28 = 2;
      goto LAB_140094d69;
    }
  }
  else {
    iVar28 = 3;
    uVar26 = local_64;
LAB_140094d69:
    FUN_1400aceb0(&local_f8,iVar28,uVar26,0);
  }
  FUN_1400aceb0(&local_f8,1,0,0);
  iVar28 = (int)plVar14[0x13];
  cVar25 = *(char *)(*plVar14 + 99);
  lVar22 = local_c8;
joined_r0x000140095115:
  if (cVar25 == '\0') {
    iVar32 = iVar28 + -1;
    if (-1 < iVar29) {
      iVar32 = iVar29;
    }
    puVar23 = (undefined1 *)((longlong)iVar32 * 0x18 + plVar14[0x12]);
  }
  else {
    puVar23 = &DAT_14011eb68;
  }
  *(int *)(puVar23 + 8) = iVar28;
  local_c8._4_4_ = (undefined4)((ulonglong)lVar22 >> 0x20);
  uVar31 = local_c8._4_4_;
  local_c8 = lVar22;
  if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
    *(int *)(plVar14 + 0x13) = iVar28 + 1;
    lVar22 = plVar14[0x12];
    lVar16 = (longlong)iVar28;
    *(undefined4 *)(lVar22 + lVar16 * 0x18) = 0x90;
    *(undefined4 *)(lVar22 + 4 + lVar16 * 0x18) = local_c8._4_4_;
    puVar30 = (undefined8 *)(lVar22 + 8 + lVar16 * 0x18);
    *puVar30 = 0;
    puVar30[1] = 0;
    lVar22 = *(longlong *)(lVar20 + 0x10);
  }
  else {
    FUN_1400535b0((longlong)plVar14,0x90,uVar31,0,0);
    lVar22 = *(longlong *)(lVar20 + 0x10);
  }
  if (lVar22 != 0) {
    iVar29 = *(int *)(lVar20 + 0x84);
    if (iVar29 != 0) {
      iVar28 = (int)plVar14[0x13];
      lVar22 = (longlong)iVar28;
      if (iVar28 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar28 + 1;
        lVar16 = plVar14[0x12];
        *(undefined8 *)(lVar16 + lVar22 * 0x18) = 0x100000046;
        *(int *)(lVar16 + 8 + lVar22 * 0x18) = iVar29;
        *(undefined4 *)(lVar16 + 0xc + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar16 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0x46,1,iVar29,0);
      }
      uVar31 = *(undefined4 *)(lVar20 + 0x88);
      iVar29 = (int)plVar14[0x13];
      lVar20 = (longlong)iVar29;
      if (iVar29 < *(int *)((longlong)plVar14 + 0x9c)) {
        *(int *)(plVar14 + 0x13) = iVar29 + 1;
        lVar22 = plVar14[0x12];
        *(undefined8 *)(lVar22 + lVar20 * 0x18) = 0x46;
        *(undefined4 *)(lVar22 + 8 + lVar20 * 0x18) = uVar31;
        *(undefined4 *)(lVar22 + 0xc + lVar20 * 0x18) = 0;
        *(undefined8 *)(lVar22 + 0x10 + lVar20 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar14,0x46,0,uVar31,0);
      }
    }
    iVar29 = (int)plVar14[0x13];
    if (*(char *)(*plVar14 + 99) == '\0') {
      iVar28 = iVar29 + -1;
      if (-1 < iVar27) {
        iVar28 = iVar27;
      }
      puVar23 = (undefined1 *)((longlong)iVar28 * 0x18 + plVar14[0x12]);
    }
    else {
      puVar23 = &DAT_14011eb68;
    }
    *(int *)(puVar23 + 4) = iVar29;
    if (iVar29 < *(int *)((longlong)plVar14 + 0x9c)) {
      lVar22 = (longlong)iVar29;
      *(int *)(plVar14 + 0x13) = iVar29 + 1;
      lVar20 = plVar14[0x12];
      *(undefined4 *)(lVar20 + lVar22 * 0x18) = 0x42;
      *(int *)(lVar20 + 4 + lVar22 * 0x18) = local_60;
      puVar30 = (undefined8 *)(lVar20 + 8 + lVar22 * 0x18);
      *puVar30 = 0;
      puVar30[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar14,0x42,local_60,0,0);
    }
  }
  return;
}

