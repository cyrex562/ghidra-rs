
void FUN_1400aefb0(ulonglong *param_1,undefined8 *param_2,longlong param_3,int param_4,int param_5,
                  int param_6,int param_7)

{
  uint uVar1;
  undefined4 uVar2;
  int iVar3;
  ushort *puVar4;
  longlong *plVar5;
  ulonglong uVar6;
  int *piVar7;
  longlong *plVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  longlong lVar12;
  longlong lVar13;
  undefined8 *puVar14;
  undefined1 uVar15;
  byte bVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  char cVar23;
  uint uVar24;
  undefined1 *puVar25;
  int local_50;
  
  uVar24 = *(byte *)((longlong)param_2 + 0x24) & 1;
  puVar4 = (ushort *)*param_2;
  iVar17 = *(int *)puVar4;
  iVar22 = (uVar24 ^ 1) + iVar17;
  iVar3 = param_6 + iVar22;
  uVar1 = *(uint *)(param_2 + 1);
  if (param_7 == 0) {
    iVar18 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = (int)param_1[7] + iVar3;
  }
  else {
    iVar18 = param_4 - param_7;
  }
  if (*(int *)(param_3 + 0xc) == 0) {
    iVar9 = *(int *)(param_3 + 8);
  }
  else {
    iVar9 = *(int *)(param_3 + 0xc) + 1;
  }
  plVar5 = (longlong *)param_1[2];
  iVar10 = *(int *)((longlong)param_1 + 0x44) + -1;
  *(int *)((longlong)param_1 + 0x44) = iVar10;
  *(int *)((longlong)param_2 + 0x1c) = iVar10;
  FUN_140078780(param_1,puVar4,iVar18,param_5,(param_5 != 0) << 2 | 1);
  cVar23 = (char)uVar24;
  if (cVar23 == '\0') {
    uVar2 = *(undefined4 *)((longlong)param_2 + 0xc);
    iVar10 = (int)plVar5[0x13];
    lVar12 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar10 + 1;
      lVar13 = plVar5[0x12];
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x7c;
      *(undefined4 *)(lVar13 + 4 + lVar12 * 0x18) = uVar2;
      *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar18 + iVar17;
      *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x7c,uVar2,iVar18 + iVar17,0);
    }
  }
  if (0 < param_6 && param_7 == 0) {
    iVar22 = iVar22 + iVar18;
    uVar6 = param_1[2];
    iVar10 = *(int *)(uVar6 + 0x98);
    lVar12 = (longlong)iVar10;
    if (iVar10 < *(int *)(uVar6 + 0x9c)) {
      *(int *)(uVar6 + 0x98) = iVar10 + 1;
      lVar13 = *(longlong *)(uVar6 + 0x90);
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x4d;
      *(int *)(lVar13 + 4 + lVar12 * 0x18) = param_4;
      *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar22;
      *(int *)(lVar13 + 0xc + lVar12 * 0x18) = param_6;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(uVar6,0x4d,param_4,iVar22,param_6);
    }
  }
  iVar22 = 0;
  if ((int)uVar1 < 1) goto LAB_1400af6f1;
  iVar10 = *(int *)(param_2 + 1);
  uVar6 = param_1[2];
  iVar22 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar22;
  piVar7 = (int *)param_2[5];
  if (piVar7 != (int *)0x0) {
    FUN_140078780(param_1,*(ushort **)(param_3 + 0x20),*piVar7,0,*(byte *)(piVar7 + 1));
  }
  iVar20 = iVar3 - iVar10;
  iVar10 = iVar10 + iVar18;
  iVar11 = *(int *)(uVar6 + 0x98);
  lVar12 = (longlong)iVar11;
  if (iVar11 < *(int *)(uVar6 + 0x9c)) {
    *(int *)(uVar6 + 0x98) = iVar11 + 1;
    lVar13 = *(longlong *)(uVar6 + 0x90);
    *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x5f;
    *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar10;
    *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar20;
    *(int *)(lVar13 + 0xc + lVar12 * 0x18) = iVar22;
    *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(uVar6,0x5f,iVar10,iVar20,iVar22);
  }
  uVar6 = param_1[7];
  iVar10 = *(int *)(param_2 + 1);
  *(int *)(param_1 + 7) = iVar10 + (int)uVar6;
  if (cVar23 == '\0') {
    iVar11 = iVar18 + iVar17;
    local_50 = (int)plVar5[0x13];
    if (local_50 < *(int *)((longlong)plVar5 + 0x9c)) {
      lVar13 = (longlong)local_50;
      *(int *)(plVar5 + 0x13) = local_50 + 1;
      lVar12 = plVar5[0x12];
      *(undefined4 *)(lVar12 + lVar13 * 0x18) = 0x14;
      goto LAB_1400af28e;
    }
    uVar15 = 0x14;
LAB_1400af2bf:
    local_50 = FUN_1400535b0((longlong)plVar5,uVar15,iVar11,0,0);
  }
  else {
    iVar11 = *(int *)((longlong)param_2 + 0xc);
    local_50 = (int)plVar5[0x13];
    if (*(int *)((longlong)plVar5 + 0x9c) <= local_50) {
      uVar15 = 0x76;
      goto LAB_1400af2bf;
    }
    lVar13 = (longlong)local_50;
    *(int *)(plVar5 + 0x13) = local_50 + 1;
    lVar12 = plVar5[0x12];
    *(undefined4 *)(lVar12 + lVar13 * 0x18) = 0x76;
LAB_1400af28e:
    *(int *)(lVar12 + 4 + lVar13 * 0x18) = iVar11;
    puVar14 = (undefined8 *)(lVar12 + 8 + lVar13 * 0x18);
    *puVar14 = 0;
    puVar14[1] = 0;
  }
  iVar20 = (int)uVar6 + 1;
  uVar2 = *(undefined4 *)(param_2 + 1);
  iVar11 = (int)plVar5[0x13];
  lVar12 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar11 + 1;
    lVar13 = plVar5[0x12];
    *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x58;
    *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar20;
    *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar18;
    *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = uVar2;
    *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar5,0x58,iVar20,iVar18,uVar2);
  }
  iVar11 = *(int *)(param_2 + 3);
  if (iVar11 < 0) {
    iVar11 = (int)plVar5[0x13] + -1;
  }
  if (*(char *)(*plVar5 + 99) == '\0') {
    puVar25 = (undefined1 *)((longlong)iVar11 * 0x18 + plVar5[0x12]);
  }
  else {
    puVar25 = &DAT_14011eb68;
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return;
  }
  *(int *)(puVar25 + 8) = iVar3 - iVar10;
  plVar8 = *(longlong **)(puVar25 + 0x10);
  FUN_1400d1de0((undefined1 (*) [16])plVar8[3],0,(ulonglong)*(ushort *)((longlong)plVar8 + 6));
  if (*(char *)(*plVar5 + 99) == '\0') {
    lVar12 = plVar5[0x12] + (longlong)(int)plVar5[0x13] * 0x18;
    if (*(char *)(plVar5[0x12] + -0x17 + (longlong)(int)plVar5[0x13] * 0x18) == '\0') {
      *(longlong **)(lVar12 + -8) = plVar8;
      *(undefined1 *)(lVar12 + -0x17) = 0xf7;
    }
    else {
      FUN_1400537b0(plVar5,lVar12 + -0x18,plVar8,0xfffffff7);
    }
  }
  else if ((*(longlong *)(*plVar5 + 0x300) == 0) &&
          (*(int *)plVar8 = (int)*plVar8 + -1, (int)*plVar8 == 0)) {
    lVar12 = plVar8[2];
    if (lVar12 == 0) {
LAB_1400af42d:
      if (DAT_14011ca28 != 0) {
        iVar10 = (*DAT_14011ca60)(plVar8);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar10;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar8);
    }
    else if (*(longlong *)(lVar12 + 0x300) == 0) {
      if (*(longlong **)(lVar12 + 0x1f0) <= plVar8) goto LAB_1400af42d;
      if (plVar8 < *(longlong **)(lVar12 + 0x1e0)) {
        if (plVar8 < *(longlong **)(lVar12 + 0x1e8)) goto LAB_1400af42d;
        *plVar8 = *(longlong *)(lVar12 + 0x1c8);
        *(longlong **)(lVar12 + 0x1c8) = plVar8;
      }
      else {
        *plVar8 = *(longlong *)(lVar12 + 0x1d8);
        *(longlong **)(lVar12 + 0x1d8) = plVar8;
      }
    }
    else {
      FUN_14001cf80(lVar12,(ulonglong)plVar8);
    }
  }
  puVar14 = FUN_140091270(param_1,(uint *)*param_2,uVar1,
                          ~(uint)*(ushort *)((longlong)plVar8 + 6) + (uint)*(ushort *)(plVar8 + 1));
  *(undefined8 **)(puVar25 + 0x10) = puVar14;
  iVar10 = (int)plVar5[0x13];
  lVar12 = (longlong)iVar10;
  iVar11 = iVar10 + 1;
  if (iVar10 < *(int *)((longlong)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar11;
    lVar13 = plVar5[0x12];
    *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x10;
    *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar11;
    *(undefined4 *)(lVar13 + 8 + lVar12 * 0x18) = 0;
    *(int *)(lVar13 + 0xc + lVar12 * 0x18) = iVar11;
    *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar5,0x10,iVar11,0,iVar11);
  }
  iVar21 = *(int *)((longlong)param_1 + 0x44) + -1;
  *(int *)((longlong)param_1 + 0x44) = iVar21;
  *(int *)((longlong)param_2 + 0x14) = iVar21;
  iVar19 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar19;
  *(int *)(param_2 + 2) = iVar19;
  iVar11 = (int)plVar5[0x13];
  lVar12 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar11 + 1;
    lVar13 = plVar5[0x12];
    *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0xc;
    *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar19;
    *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar21;
    *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
    *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar5,0xc,iVar19,iVar21,0);
  }
  uVar2 = *(undefined4 *)((longlong)param_2 + 0xc);
  iVar11 = (int)plVar5[0x13];
  lVar12 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar11 + 1;
    lVar13 = plVar5[0x12];
    *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x90;
    *(undefined4 *)(lVar13 + 4 + lVar12 * 0x18) = uVar2;
    puVar14 = (undefined8 *)(lVar13 + 8 + lVar12 * 0x18);
    *puVar14 = 0;
    puVar14[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar5,0x90,uVar2,0,0);
  }
  if (iVar9 != 0) {
    uVar2 = *(undefined4 *)((longlong)param_2 + 0x1c);
    iVar11 = (int)plVar5[0x13];
    lVar12 = (longlong)iVar11;
    if (iVar11 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar11 + 1;
      lVar13 = plVar5[0x12];
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x14;
      *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar9;
      *(undefined4 *)(lVar13 + 8 + lVar12 * 0x18) = uVar2;
      *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x14,iVar9,uVar2,0);
    }
  }
  if (*(char *)(*plVar5 + 99) == '\0') {
    iVar11 = (int)plVar5[0x13] + -1;
    if (-1 < local_50) {
      iVar11 = local_50;
    }
    puVar25 = (undefined1 *)((longlong)iVar11 * 0x18 + plVar5[0x12]);
  }
  else {
    puVar25 = &DAT_14011eb68;
  }
  *(int *)(puVar25 + 8) = (int)plVar5[0x13];
  uVar2 = *(undefined4 *)(param_2 + 1);
  uVar6 = param_1[2];
  iVar11 = *(int *)(uVar6 + 0x98);
  lVar12 = (longlong)iVar11;
  if (iVar11 < *(int *)(uVar6 + 0x9c)) {
    *(int *)(uVar6 + 0x98) = iVar11 + 1;
    lVar13 = *(longlong *)(uVar6 + 0x90);
    *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x4d;
    *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar18;
    *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar20;
    *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = uVar2;
    *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0(uVar6,0x4d,iVar18,iVar20,uVar2);
  }
  if (*(char *)(*plVar5 + 99) == '\0') {
    iVar11 = (int)plVar5[0x13] + -1;
    if (-1 < iVar10) {
      iVar11 = iVar10;
    }
    puVar25 = (undefined1 *)((longlong)iVar11 * 0x18 + plVar5[0x12]);
  }
  else {
    puVar25 = &DAT_14011eb68;
  }
  *(int *)(puVar25 + 8) = (int)plVar5[0x13];
LAB_1400af6f1:
  iVar10 = 0;
  if (iVar9 != 0) {
    uVar2 = *(undefined4 *)((longlong)param_2 + 0xc);
    iVar10 = (int)plVar5[0x13];
    lVar12 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar10 + 1;
      lVar13 = plVar5[0x12];
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x3b;
      *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar9;
      *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar10 + 4;
      *(undefined4 *)(lVar13 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x3b,iVar9,iVar10 + 4,0);
    }
    iVar9 = (int)plVar5[0x13];
    lVar12 = (longlong)iVar9;
    if (iVar9 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar9 + 1;
      lVar13 = plVar5[0x12];
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x22;
      *(undefined4 *)(lVar13 + 4 + lVar12 * 0x18) = uVar2;
      puVar14 = (undefined8 *)(lVar13 + 8 + lVar12 * 0x18);
      *puVar14 = 0;
      puVar14[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x22,uVar2,0,0);
    }
    iVar10 = (int)plVar5[0x13];
    if (iVar10 < *(int *)((longlong)plVar5 + 0x9c)) {
      lVar13 = (longlong)iVar10;
      *(int *)(plVar5 + 0x13) = iVar10 + 1;
      lVar12 = plVar5[0x12];
      *(undefined4 *)(lVar12 + lVar13 * 0x18) = 0x27;
      *(undefined4 *)(lVar12 + 4 + lVar13 * 0x18) = uVar2;
      *(undefined4 *)(lVar12 + 8 + lVar13 * 0x18) = 0;
      *(uint *)(lVar12 + 0xc + lVar13 * 0x18) = uVar1 + iVar18;
      *(undefined8 *)(lVar12 + 0x10 + lVar13 * 0x18) = 0;
    }
    else {
      iVar10 = FUN_1400535b0((longlong)plVar5,0x27,uVar2,0,uVar1 + iVar18);
    }
    if (*(char *)(*plVar5 + 99) == '\0') {
      lVar12 = plVar5[0x12];
      *(undefined1 *)(lVar12 + 1 + (longlong)iVar10 * 0x18) = 0xfd;
      *(uint *)(lVar12 + 0x10 + (longlong)iVar10 * 0x18) = iVar17 - uVar1;
    }
    iVar17 = (int)plVar5[0x13];
    lVar12 = (longlong)iVar17;
    if (iVar17 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar17 + 1;
      lVar13 = plVar5[0x12];
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x80;
      *(undefined4 *)(lVar13 + 4 + lVar12 * 0x18) = uVar2;
      puVar14 = (undefined8 *)(lVar13 + 8 + lVar12 * 0x18);
      *puVar14 = 0;
      puVar14[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x80,uVar2,0,0);
    }
  }
  if (iVar22 == 0) {
    iVar17 = *(int *)(param_2 + 1);
    uVar6 = param_1[2];
    iVar22 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar22;
    piVar7 = (int *)param_2[5];
    if (piVar7 != (int *)0x0) {
      FUN_140078780(param_1,*(ushort **)(param_3 + 0x20),*piVar7,0,*(byte *)(piVar7 + 1));
    }
    iVar11 = iVar3 - iVar17;
    iVar17 = iVar17 + iVar18;
    iVar9 = *(int *)(uVar6 + 0x98);
    lVar12 = (longlong)iVar9;
    if (iVar9 < *(int *)(uVar6 + 0x9c)) {
      *(int *)(uVar6 + 0x98) = iVar9 + 1;
      lVar13 = *(longlong *)(uVar6 + 0x90);
      *(undefined4 *)(lVar13 + lVar12 * 0x18) = 0x5f;
      *(int *)(lVar13 + 4 + lVar12 * 0x18) = iVar17;
      *(int *)(lVar13 + 8 + lVar12 * 0x18) = iVar11;
      *(int *)(lVar13 + 0xc + lVar12 * 0x18) = iVar22;
      *(undefined8 *)(lVar13 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(uVar6,0x5f,iVar17,iVar11,iVar22);
    }
  }
  bVar16 = *(byte *)((longlong)param_2 + 0x24) & 1 | 0x88;
  uVar2 = *(undefined4 *)((longlong)param_2 + 0xc);
  iVar17 = (int)plVar5[0x13];
  if (iVar17 < *(int *)((longlong)plVar5 + 0x9c)) {
    lVar13 = (longlong)iVar17;
    *(int *)(plVar5 + 0x13) = iVar17 + 1;
    lVar12 = plVar5[0x12];
    *(byte *)(lVar12 + lVar13 * 0x18) = bVar16;
    *(undefined2 *)(lVar12 + 2 + lVar13 * 0x18) = 0;
    *(undefined4 *)(lVar12 + 4 + lVar13 * 0x18) = uVar2;
    *(int *)(lVar12 + 8 + lVar13 * 0x18) = iVar22;
    *(uint *)(lVar12 + 0xc + lVar13 * 0x18) = iVar18 + uVar1;
    *(undefined8 *)(lVar12 + 0x10 + lVar13 * 0x18) = 0;
    *(undefined1 *)(lVar12 + 1 + lVar13 * 0x18) = 0;
  }
  else {
    iVar17 = FUN_1400535b0((longlong)plVar5,bVar16,uVar2,iVar22,iVar18 + uVar1);
  }
  if (*(char *)(*plVar5 + 99) == '\0') {
    lVar12 = plVar5[0x12];
    *(undefined1 *)(lVar12 + 1 + (longlong)iVar17 * 0x18) = 0xfd;
    *(uint *)(lVar12 + 0x10 + (longlong)iVar17 * 0x18) = iVar3 - uVar1;
  }
  if (iVar10 != 0) {
    iVar3 = *(int *)(param_2 + 4);
    if (iVar3 == 0) {
      iVar3 = (int)plVar5[0x13];
    }
    if (iVar10 < 0) {
      iVar10 = (int)plVar5[0x13] + -1;
    }
    if (*(char *)(*plVar5 + 99) == '\0') {
      puVar25 = (undefined1 *)((longlong)iVar10 * 0x18 + plVar5[0x12]);
    }
    else {
      puVar25 = &DAT_14011eb68;
    }
    *(int *)(puVar25 + 8) = iVar3;
  }
  return;
}

