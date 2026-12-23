
int FUN_14009ac40(longlong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                 undefined4 param_5,int param_6,longlong *param_7,undefined4 param_8)

{
  int iVar1;
  undefined8 *puVar2;
  char cVar3;
  int iVar4;
  undefined4 uVar5;
  int iVar6;
  longlong *plVar7;
  int iVar8;
  longlong lVar9;
  byte bVar10;
  int iVar11;
  longlong lVar12;
  undefined1 *puVar13;
  longlong *plVar14;
  undefined1 uVar15;
  undefined4 uVar16;
  int iVar17;
  int iVar18;
  undefined4 uVar19;
  
  plVar7 = (longlong *)param_1[2];
  iVar4 = (int)plVar7[0x13];
  iVar17 = *(int *)((longlong)param_1 + 0x44);
  iVar18 = iVar17 + -1;
  *(int *)((longlong)param_1 + 0x44) = iVar18;
  if (param_6 != 0) {
    if (iVar4 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar9 = (longlong)iVar4;
      *(int *)(plVar7 + 0x13) = iVar4 + 1;
      lVar12 = plVar7[0x12];
      *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x14;
      *(int *)(lVar12 + 4 + lVar9 * 0x18) = param_6;
      puVar2 = (undefined8 *)(lVar12 + 8 + lVar9 * 0x18);
      *puVar2 = 0;
      puVar2[1] = 0;
      iVar11 = iVar4;
    }
    else {
      iVar11 = FUN_1400535b0((longlong)plVar7,0x14,param_6,0,0);
    }
    uVar16 = *(undefined4 *)(param_3 + 0xc);
    uVar5 = *(undefined4 *)(param_3 + 0x10);
    iVar1 = param_6 + 1;
    if (param_7 != (longlong *)0x0) {
      *(int *)param_7 = (int)*param_7 + 1;
    }
    iVar8 = FUN_140073cc0(plVar7,0x58,uVar16,iVar1,uVar5,param_7,0xfffffff7);
    iVar8 = iVar8 + 2;
    iVar6 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar6;
    if (iVar6 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar6 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x10;
      *(int *)(lVar9 + 4 + lVar12 * 0x18) = iVar8;
      *(int *)(lVar9 + 8 + lVar12 * 0x18) = iVar18;
      *(int *)(lVar9 + 0xc + lVar12 * 0x18) = iVar8;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x10,iVar8,iVar18,iVar8);
    }
    iVar6 = (int)plVar7[0x13];
    if (*(char *)(*plVar7 + 99) == '\0') {
      iVar8 = iVar6 + -1;
      if (-1 < iVar11) {
        iVar8 = iVar11;
      }
      puVar13 = (undefined1 *)((longlong)iVar8 * 0x18 + plVar7[0x12]);
    }
    else {
      puVar13 = &DAT_14011eb68;
    }
    *(int *)(puVar13 + 8) = iVar6;
    uVar16 = *(undefined4 *)(param_3 + 0xc);
    iVar11 = *(int *)(param_3 + 0x10) + -1;
    if (iVar6 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar9 = (longlong)iVar6;
      *(int *)(plVar7 + 0x13) = iVar6 + 1;
      lVar12 = plVar7[0x12];
      *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x4e;
      *(undefined4 *)(lVar12 + 4 + lVar9 * 0x18) = uVar16;
      *(int *)(lVar12 + 8 + lVar9 * 0x18) = iVar1;
      *(int *)(lVar12 + 0xc + lVar9 * 0x18) = iVar11;
      *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x4e,uVar16,iVar1,iVar11);
    }
    iVar11 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar11;
    if (iVar11 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar11 + 1;
      lVar9 = plVar7[0x12];
      *(undefined8 *)(lVar9 + lVar12 * 0x18) = 0x100000046;
      *(int *)(lVar9 + 8 + lVar12 * 0x18) = param_6;
      *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x46,1,param_6,0);
    }
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return 0;
  }
  iVar11 = *(int *)(param_2 + 0xc);
  if (0 < iVar11) {
    iVar1 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar1;
    if (iVar1 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar1 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x31;
      *(int *)(lVar9 + 4 + lVar12 * 0x18) = iVar11;
      *(int *)(lVar9 + 8 + lVar12 * 0x18) = iVar18;
      *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = 1;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x31,iVar11,iVar18,1);
    }
  }
  switch(*param_4) {
  case 10:
    uVar16 = *(undefined4 *)(param_3 + 0xc);
    uVar19 = *(undefined4 *)(param_3 + 0x10);
    uVar5 = *(undefined4 *)(param_4 + 4);
    plVar14 = (longlong *)param_1[2];
    iVar18 = (int)plVar14[0x13];
    lVar12 = (longlong)iVar18;
    if (iVar18 < *(int *)((longlong)plVar14 + 0x9c)) {
      *(int *)(plVar14 + 0x13) = iVar18 + 1;
      lVar9 = plVar14[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x4d;
      *(undefined4 *)(lVar9 + 4 + lVar12 * 0x18) = uVar16;
      *(undefined4 *)(lVar9 + 8 + lVar12 * 0x18) = uVar5;
      *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = uVar19;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
      goto LAB_14009b422;
    }
    uVar15 = 0x4d;
    break;
  case 0xb:
    if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
      iVar18 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar18;
    }
    else {
      bVar10 = *(char *)((longlong)param_1 + 0x1f) - 1;
      *(byte *)((longlong)param_1 + 0x1f) = bVar10;
      iVar18 = *(int *)((longlong)param_1 + (ulonglong)bVar10 * 4 + 200);
    }
    FUN_140073cc0(plVar7,0x5f,*(undefined4 *)(param_3 + 0xc),*(undefined4 *)(param_3 + 0x10),iVar18,
                  *(longlong **)(param_4 + 0x18),*(undefined4 *)(param_3 + 0x10));
    uVar16 = *(undefined4 *)(param_4 + 4);
    uVar5 = *(undefined4 *)(param_3 + 0xc);
    uVar19 = *(undefined4 *)(param_3 + 0x10);
    iVar11 = (int)plVar7[0x13];
    if (iVar11 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar9 = (longlong)iVar11;
      *(int *)(plVar7 + 0x13) = iVar11 + 1;
      lVar12 = plVar7[0x12];
      *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x88;
      *(undefined4 *)(lVar12 + 4 + lVar9 * 0x18) = uVar16;
      *(int *)(lVar12 + 8 + lVar9 * 0x18) = iVar18;
      *(undefined4 *)(lVar12 + 0xc + lVar9 * 0x18) = uVar5;
      *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      iVar11 = FUN_1400535b0((longlong)plVar7,0x88,uVar16,iVar18,uVar5);
    }
    if (*(char *)(*plVar7 + 99) == '\0') {
      lVar12 = plVar7[0x12];
      *(undefined1 *)(lVar12 + 1 + (longlong)iVar11 * 0x18) = 0xfd;
      *(undefined4 *)(lVar12 + 0x10 + (longlong)iVar11 * 0x18) = uVar19;
    }
    goto joined_r0x00014009b22d;
  case 0xc:
    cVar3 = *(char *)((longlong)param_1 + 0x1f);
    if (cVar3 == '\0') {
      iVar18 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar18;
LAB_14009b0b9:
      iVar11 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar11;
    }
    else {
      bVar10 = cVar3 - 1;
      *(byte *)((longlong)param_1 + 0x1f) = bVar10;
      iVar18 = *(int *)((longlong)param_1 + (ulonglong)bVar10 * 4 + 200);
      if (bVar10 == 0) goto LAB_14009b0b9;
      *(byte *)((longlong)param_1 + 0x1f) = cVar3 - 2U;
      iVar11 = *(int *)((longlong)param_1 + (ulonglong)(byte)(cVar3 - 2U) * 4 + 200);
    }
    uVar16 = *(undefined4 *)(param_3 + 0xc);
    uVar5 = *(undefined4 *)(param_3 + 0x10);
    iVar1 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar1;
    if (iVar1 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar1 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x5f;
      *(undefined4 *)(lVar9 + 4 + lVar12 * 0x18) = uVar16;
      *(undefined4 *)(lVar9 + 8 + lVar12 * 0x18) = uVar5;
      *(int *)(lVar9 + 0xc + lVar12 * 0x18) = iVar18;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x5f,uVar16,uVar5,iVar18);
    }
    uVar16 = *(undefined4 *)(param_4 + 4);
    iVar1 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar1;
    if (iVar1 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar1 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x7d;
      *(undefined4 *)(lVar9 + 4 + lVar12 * 0x18) = uVar16;
      *(int *)(lVar9 + 8 + lVar12 * 0x18) = iVar11;
      *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x7d,uVar16,iVar11,0);
    }
    uVar16 = *(undefined4 *)(param_4 + 4);
    iVar1 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar1;
    if (iVar1 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar1 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x7e;
      *(undefined4 *)(lVar9 + 4 + lVar12 * 0x18) = uVar16;
      *(int *)(lVar9 + 8 + lVar12 * 0x18) = iVar18;
      *(int *)(lVar9 + 0xc + lVar12 * 0x18) = iVar11;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x7e,uVar16,iVar18,iVar11);
    }
    if (0 < (longlong)(int)plVar7[0x13]) {
      *(undefined2 *)(plVar7[0x12] + -0x16 + (longlong)(int)plVar7[0x13] * 0x18) = 8;
    }
    if (iVar11 != 0) {
      bVar10 = *(byte *)((longlong)param_1 + 0x1f);
      if ((ulonglong)bVar10 < 8) {
        *(byte *)((longlong)param_1 + 0x1f) = bVar10 + 1;
        *(int *)((longlong)param_1 + (ulonglong)bVar10 * 4 + 200) = iVar11;
      }
    }
joined_r0x00014009b22d:
    if (iVar18 != 0) {
      bVar10 = *(byte *)((longlong)param_1 + 0x1f);
      if ((ulonglong)bVar10 < 8) {
        *(byte *)((longlong)param_1 + 0x1f) = bVar10 + 1;
        *(int *)((longlong)param_1 + (ulonglong)bVar10 * 4 + 200) = iVar18;
      }
    }
    goto LAB_14009b422;
  case 0xd:
    iVar18 = *(int *)(param_4 + 0xc);
    if (iVar18 == 0) {
      iVar11 = *(int *)(param_3 + 0x10);
      if (iVar11 == 1) {
        if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
          iVar18 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar18;
        }
        else {
          bVar10 = *(char *)((longlong)param_1 + 0x1f) - 1;
          *(byte *)((longlong)param_1 + 0x1f) = bVar10;
          iVar18 = *(int *)((longlong)param_1 + (ulonglong)bVar10 * 4 + 200);
        }
      }
      else if ((int)param_1[5] < iVar11) {
        iVar18 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = (int)param_1[7] + iVar11;
      }
      else {
        iVar18 = *(int *)((longlong)param_1 + 0x2c);
        *(int *)((longlong)param_1 + 0x2c) = iVar18 + iVar11;
        *(int *)(param_1 + 5) = (int)param_1[5] - iVar11;
      }
      *(int *)(param_4 + 0xc) = iVar18;
      *(int *)(param_4 + 0x10) = iVar11;
    }
    uVar16 = *(undefined4 *)(param_3 + 0xc);
    uVar5 = *(undefined4 *)(param_3 + 0x10);
    lVar12 = param_1[2];
    iVar11 = *(int *)(lVar12 + 0x98);
    lVar9 = (longlong)iVar11;
    if (iVar11 < *(int *)(lVar12 + 0x9c)) {
      *(int *)(lVar12 + 0x98) = iVar11 + 1;
      lVar12 = *(longlong *)(lVar12 + 0x90);
      *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x4d;
      *(undefined4 *)(lVar12 + 4 + lVar9 * 0x18) = uVar16;
      *(int *)(lVar12 + 8 + lVar9 * 0x18) = iVar18;
      *(undefined4 *)(lVar12 + 0xc + lVar9 * 0x18) = uVar5;
      *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(lVar12,0x4d,uVar16,iVar18,uVar5);
    }
    uVar16 = *(undefined4 *)(param_4 + 4);
    iVar18 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar18;
    if (iVar18 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar18 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0xe;
      *(undefined4 *)(lVar9 + 4 + lVar12 * 0x18) = uVar16;
      puVar2 = (undefined8 *)(lVar9 + 8 + lVar12 * 0x18);
      *puVar2 = 0;
      puVar2[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0xe,uVar16,0,0);
    }
    goto LAB_14009b422;
  default:
    uVar16 = *(undefined4 *)(param_3 + 0xc);
    uVar5 = *(undefined4 *)(param_3 + 0x10);
    iVar18 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar18;
    if (iVar18 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar18 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x52;
      *(undefined4 *)(lVar9 + 4 + lVar12 * 0x18) = uVar16;
      *(undefined4 *)(lVar9 + 8 + lVar12 * 0x18) = uVar5;
      *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
      goto LAB_14009b422;
    }
    uVar19 = 0;
    uVar15 = 0x52;
    plVar14 = plVar7;
  }
  FUN_1400535b0((longlong)plVar14,uVar15,uVar16,uVar5,uVar19);
LAB_14009b422:
  iVar18 = *(int *)(param_2 + 8);
  if (iVar18 != 0) {
    iVar11 = (int)plVar7[0x13];
    lVar12 = (longlong)iVar11;
    if (iVar11 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar11 + 1;
      lVar9 = plVar7[0x12];
      *(undefined4 *)(lVar9 + lVar12 * 0x18) = 0x3c;
      *(int *)(lVar9 + 4 + lVar12 * 0x18) = iVar18;
      *(undefined4 *)(lVar9 + 8 + lVar12 * 0x18) = param_8;
      *(undefined4 *)(lVar9 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x3c,iVar18,param_8,0);
    }
  }
  plVar14 = (longlong *)plVar7[3];
  iVar17 = -iVar17;
  if (*(int *)((longlong)plVar14 + 0x44) + (int)plVar14[9] < 0) {
    FUN_14007fcb0(plVar14,(longlong)plVar7,iVar17);
    iVar18 = (int)plVar7[0x13];
  }
  else {
    iVar18 = (int)plVar7[0x13];
    *(int *)(plVar14[10] + (longlong)iVar17 * 4) = iVar18;
  }
  if (iVar18 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar18 + 1;
    lVar12 = plVar7[0x12];
    lVar9 = (longlong)iVar18;
    *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x42;
    *(undefined4 *)(lVar12 + 4 + lVar9 * 0x18) = param_5;
    puVar2 = (undefined8 *)(lVar12 + 8 + lVar9 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x42,param_5,0,0);
  }
  return iVar4;
}

