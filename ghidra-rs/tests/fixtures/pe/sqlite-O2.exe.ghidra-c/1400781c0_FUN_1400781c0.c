
ulonglong FUN_1400781c0(longlong *param_1,uint *param_2,ulonglong param_3,ulonglong param_4)

{
  uint uVar1;
  int iVar2;
  longlong *plVar3;
  byte *pbVar4;
  char cVar5;
  undefined2 uVar6;
  int iVar7;
  ulonglong uVar8;
  uint *puVar9;
  undefined8 uVar10;
  undefined7 extraout_var;
  undefined6 extraout_var_00;
  ulonglong uVar11;
  longlong lVar12;
  longlong lVar13;
  char *pcVar14;
  undefined1 uVar15;
  longlong *plVar16;
  int iVar17;
  undefined4 uVar18;
  longlong lVar19;
  byte local_98 [32];
  uint *local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  ulonglong local_50;
  int local_44;
  
  uVar11 = param_4 & 0xffffffff;
  iVar17 = (int)param_4;
  if (5 < (uint)param_3) {
    uVar11 = FUN_140074a40((ulonglong *)param_1,*(byte **)(param_2 + 2),uVar11);
    return uVar11;
  }
  plVar3 = (longlong *)param_1[2];
  switch(param_3 & 0xffffffff) {
  case 0:
    uVar1 = *param_2;
    local_50 = (ulonglong)*(uint *)((longlong)param_1 + 0x44);
    local_44 = *(uint *)((longlong)param_1 + 0x44) - 1;
    *(int *)((longlong)param_1 + 0x44) = local_44;
    if (plVar3 != (longlong *)0x0) {
      pbVar4 = *(byte **)(param_2 + 2);
      uVar8 = FUN_140074a40((ulonglong *)param_1,pbVar4,uVar11);
      iVar7 = (int)uVar8;
      if (iVar7 != iVar17) {
        if ((pbVar4 == (byte *)0x0) || (uVar15 = 0x4e, (pbVar4[6] & 0x20) == 0)) {
          uVar15 = 0x4f;
        }
        lVar12 = param_1[2];
        iVar2 = *(int *)(lVar12 + 0x98);
        lVar13 = (longlong)iVar2;
        if (iVar2 < *(int *)(lVar12 + 0x9c)) {
          *(int *)(lVar12 + 0x98) = iVar2 + 1;
          lVar12 = *(longlong *)(lVar12 + 0x90);
          *(undefined1 *)(lVar12 + lVar13 * 0x18) = uVar15;
          *(undefined2 *)(lVar12 + 2 + lVar13 * 0x18) = 0;
          *(int *)(lVar12 + 4 + lVar13 * 0x18) = iVar7;
          *(int *)(lVar12 + 8 + lVar13 * 0x18) = iVar17;
          *(undefined4 *)(lVar12 + 0xc + lVar13 * 0x18) = 0;
          *(undefined8 *)(lVar12 + 0x10 + lVar13 * 0x18) = 0;
          *(undefined1 *)(lVar12 + 1 + lVar13 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(lVar12,uVar15,iVar7,iVar17,0);
        }
      }
    }
    if (1 < (int)uVar1) {
      lVar12 = 0;
      do {
        iVar7 = (int)plVar3[0x13];
        lVar13 = (longlong)iVar7;
        if (iVar7 < *(int *)((longlong)plVar3 + 0x9c)) {
          *(int *)(plVar3 + 0x13) = iVar7 + 1;
          lVar19 = plVar3[0x12];
          *(undefined4 *)(lVar19 + lVar13 * 0x18) = 0x33;
          *(int *)(lVar19 + 4 + lVar13 * 0x18) = iVar17;
          *(int *)(lVar19 + 8 + lVar13 * 0x18) = local_44;
          *(undefined4 *)(lVar19 + 0xc + lVar13 * 0x18) = 0;
          *(undefined8 *)(lVar19 + 0x10 + lVar13 * 0x18) = 0;
          lVar13 = param_1[2];
        }
        else {
          FUN_1400535b0((longlong)plVar3,0x33,iVar17,local_44,0);
          lVar13 = param_1[2];
        }
        if (lVar13 != 0) {
          pbVar4 = *(byte **)((longlong)param_2 + lVar12 + 0x28);
          uVar8 = FUN_140074a40((ulonglong *)param_1,pbVar4,uVar11);
          iVar7 = (int)uVar8;
          if (iVar7 != iVar17) {
            if ((pbVar4 == (byte *)0x0) || (uVar15 = 0x4e, (pbVar4[6] & 0x20) == 0)) {
              uVar15 = 0x4f;
            }
            lVar13 = param_1[2];
            iVar2 = *(int *)(lVar13 + 0x98);
            lVar19 = (longlong)iVar2;
            if (iVar2 < *(int *)(lVar13 + 0x9c)) {
              *(int *)(lVar13 + 0x98) = iVar2 + 1;
              lVar13 = *(longlong *)(lVar13 + 0x90);
              *(undefined1 *)(lVar13 + lVar19 * 0x18) = uVar15;
              *(undefined2 *)(lVar13 + 2 + lVar19 * 0x18) = 0;
              *(int *)(lVar13 + 4 + lVar19 * 0x18) = iVar7;
              *(int *)(lVar13 + 8 + lVar19 * 0x18) = iVar17;
              *(undefined4 *)(lVar13 + 0xc + lVar19 * 0x18) = 0;
              *(undefined8 *)(lVar13 + 0x10 + lVar19 * 0x18) = 0;
              *(undefined1 *)(lVar13 + 1 + lVar19 * 0x18) = 0;
            }
            else {
              FUN_1400535b0(lVar13,uVar15,iVar7,iVar17,0);
            }
          }
        }
        lVar12 = lVar12 + 0x20;
      } while ((ulonglong)uVar1 * 0x20 + -0x20 != lVar12);
    }
    uVar1 = *(uint *)(plVar3 + 0x13);
    if (*(char *)(*plVar3 + 99) == '\0') {
      pcVar14 = (char *)(plVar3[0x12] + (longlong)(int)uVar1 * 0x18 + -0x18);
    }
    else {
      pcVar14 = &DAT_14011eb68;
    }
    if (0 < (int)uVar1 && *pcVar14 == 'N') {
      *(undefined2 *)(plVar3[0x12] + -0x16 + (ulonglong)uVar1 * 0x18) = 1;
    }
    plVar16 = (longlong *)plVar3[3];
    if (*(int *)((longlong)plVar16 + 0x44) + (int)plVar16[9] < 0) {
      FUN_14007fcb0(plVar16,(longlong)plVar3,-(int)local_50);
    }
    else {
      *(uint *)(plVar16[10] + (longlong)-(int)local_50 * 4) = uVar1;
    }
    break;
  case 1:
    if (**(char **)(param_2 + 10) == -0x5a) {
      uVar6 = FUN_14007ce40(*(char **)(param_2 + 2),*(undefined4 *)(*(char **)(param_2 + 10) + 0x2c)
                           );
      uVar18 = (undefined4)CONCAT62(extraout_var_00,uVar6);
      goto LAB_140078319;
    }
    iVar7 = (int)plVar3[0x13];
    lVar12 = (longlong)iVar7;
    if (iVar7 < *(int *)((longlong)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar7 + 1;
      lVar13 = plVar3[0x12];
      *(undefined8 *)(lVar13 + lVar12 * 0x18) = 0x49;
      *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar17;
      *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
      return uVar11;
    }
    uVar15 = 0x49;
    uVar18 = 0;
    goto LAB_140078374;
  case 2:
    uVar10 = FUN_14007cda0(param_1,*(byte **)(param_2 + 2),*(byte **)(param_2 + 10),0xffffffff);
    uVar18 = (undefined4)uVar10;
    goto LAB_140078319;
  case 3:
    cVar5 = FUN_14007c680((longlong *)0x0,*(byte **)(param_2 + 2),*(byte **)(param_2 + 10),
                          0xffffffff);
    uVar18 = (undefined4)CONCAT71(extraout_var,cVar5);
LAB_140078319:
    iVar7 = (int)plVar3[0x13];
    lVar12 = (longlong)iVar7;
    if (iVar7 < *(int *)((longlong)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar7 + 1;
      lVar13 = plVar3[0x12];
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x46;
      *(undefined4 *)(lVar13 + 4 + lVar12 * 0x18) = uVar18;
      *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar17;
      *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      uVar15 = 0x46;
LAB_140078374:
      FUN_1400535b0((longlong)plVar3,uVar15,uVar18,iVar17,0);
    }
    break;
  case 4:
    puVar9 = FUN_14007bd30(*(char **)(param_2 + 2),param_2,param_3,param_4);
    if ((char)puVar9 < 'A') {
      plVar16 = (longlong *)&DAT_1401045f4;
    }
    else {
      plVar16 = (longlong *)
                (&DAT_1401045e0 +
                *(int *)(&DAT_1401045e0 + (ulonglong)(((uint)puVar9 & 0xff) - 0x41) * 4));
    }
    iVar7 = (int)plVar3[0x13];
    if (iVar7 < *(int *)((longlong)plVar3 + 0x9c)) {
      lVar13 = (longlong)iVar7;
      *(int *)(plVar3 + 0x13) = iVar7 + 1;
      lVar12 = plVar3[0x12];
      *(undefined8 *)(lVar12 + lVar13 * 0x18) = 0x74;
      *(int *)(lVar12 + 8 + lVar13 * 0x18) = iVar17;
      *(undefined4 *)(lVar12 + 0xc + lVar13 * 0x18) = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar13 * 0x18) = 0;
    }
    else {
      iVar7 = FUN_1400535b0((longlong)plVar3,0x74,0,iVar17,0);
    }
    if (*(char *)(*plVar3 + 99) == '\0') {
      if (iVar7 < 0) {
        iVar7 = (int)plVar3[0x13] + -1;
      }
      FUN_1400537b0(plVar3,(longlong)iVar7 * 0x18 + plVar3[0x12],plVar16,0);
    }
    break;
  case 5:
    local_98[8] = 0;
    local_98[9] = 0;
    local_98[10] = 0;
    local_98[0xb] = 0;
    local_98[0xc] = 0;
    local_98[0xd] = 0;
    local_98[0xe] = 0;
    local_98[0xf] = 0;
    uStack_70 = 0;
    local_68 = 0;
    uStack_60 = 0;
    local_98[0x10] = 0;
    local_98[0x11] = 0;
    local_98[0x12] = 0;
    local_98[0x13] = 0;
    local_98[0x14] = 0;
    local_98[0x15] = 0;
    local_98[0x16] = 0;
    local_98[0x17] = 0;
    local_98[0x18] = 0;
    local_98[0x19] = 0;
    local_98[0x1a] = 0;
    local_98[0x1b] = 0;
    local_98[0x1c] = 0;
    local_98[0x1d] = 0;
    local_98[0x1e] = 0;
    local_98[0x1f] = 0;
    local_58 = 0;
    local_98[0] = 0x9c;
    local_98[1] = 0;
    local_98[2] = 0;
    local_98[3] = 0;
    local_98[4] = 0;
    local_98[5] = 0;
    local_98[6] = 0;
    local_98[7] = 0;
    local_78 = param_2;
    uVar11 = FUN_140074a40((ulonglong *)param_1,local_98,uVar11);
    uVar11 = uVar11 & 0xffffffff;
  }
  return uVar11;
}

