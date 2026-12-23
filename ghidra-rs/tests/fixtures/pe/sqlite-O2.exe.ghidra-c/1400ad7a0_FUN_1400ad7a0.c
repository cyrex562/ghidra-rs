
void FUN_1400ad7a0(undefined8 *param_1,uint param_2,undefined4 param_3,undefined4 param_4,
                  undefined4 param_5,undefined4 param_6)

{
  char cVar1;
  ulonglong *puVar2;
  longlong lVar3;
  longlong *plVar4;
  int iVar5;
  longlong *plVar6;
  longlong lVar7;
  longlong lVar8;
  undefined8 *puVar9;
  int iVar10;
  int iVar11;
  undefined1 *puVar12;
  undefined1 uVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  byte bVar19;
  int local_48;
  
  puVar2 = (ulonglong *)*param_1;
  plVar6 = (longlong *)puVar2[2];
  if (plVar6 == (longlong *)0x0) {
    if ((puVar2[0x14] == 0) && ((*(byte *)(*puVar2 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)puVar2 + 0x23) = 1;
    }
    plVar6 = FUN_1400119b0((longlong *)puVar2);
  }
  lVar3 = *(longlong *)(param_1[1] + 0x18);
  cVar1 = *(char *)((longlong)puVar2 + 0x1f);
  if (cVar1 == '\0') {
    iVar14 = (int)puVar2[7] + 1;
    *(int *)(puVar2 + 7) = iVar14;
LAB_1400ad837:
    iVar17 = (int)puVar2[7] + 1;
    iVar18 = iVar17;
  }
  else {
    bVar19 = cVar1 - 1;
    *(byte *)((longlong)puVar2 + 0x1f) = bVar19;
    iVar14 = *(int *)((longlong)puVar2 + (ulonglong)bVar19 * 4 + 200);
    if (bVar19 == 0) goto LAB_1400ad837;
    *(byte *)((longlong)puVar2 + 0x1f) = cVar1 - 2U;
    iVar17 = *(int *)((longlong)puVar2 + (ulonglong)(byte)(cVar1 - 2U) * 4 + 200);
    iVar18 = (int)puVar2[7];
  }
  iVar18 = iVar18 + 1;
  *(int *)(puVar2 + 7) = iVar18;
  iVar15 = *(int *)((longlong)puVar2 + 0x44);
  iVar5 = iVar15 + -1;
  *(int *)((longlong)puVar2 + 0x44) = iVar5;
  FUN_1400ade30(param_1,param_3,iVar14);
  FUN_1400ade30(param_1,param_5,iVar17);
  bVar19 = *(byte *)(lVar3 + 0x18);
  uVar16 = 0x37;
  if (param_2 != 0x39) {
    uVar16 = param_2 == 0x36 ^ 0x39;
  }
  if ((bVar19 & 1) == 0) {
    uVar16 = param_2;
  }
  if ((bVar19 & 2) == 0) goto LAB_1400adb44;
  local_48 = (int)plVar6[0x13];
  if (local_48 < *(int *)((longlong)plVar6 + 0x9c)) {
    lVar7 = (longlong)local_48;
    *(int *)(plVar6 + 0x13) = local_48 + 1;
    lVar8 = plVar6[0x12];
    *(undefined4 *)(lVar8 + lVar7 * 0x18) = 0x33;
    *(int *)(lVar8 + 4 + lVar7 * 0x18) = iVar14;
    puVar9 = (undefined8 *)(lVar8 + 8 + lVar7 * 0x18);
    *puVar9 = 0;
    puVar9[1] = 0;
    if (uVar16 != 0x36) goto LAB_1400ad8ed;
LAB_1400ad956:
    iVar11 = (int)plVar6[0x13];
    lVar8 = (longlong)iVar11;
    if (*(int *)((longlong)plVar6 + 0x9c) <= iVar11) {
      uVar13 = 0x33;
      goto LAB_1400ad9ed;
    }
    *(int *)(plVar6 + 0x13) = iVar11 + 1;
    lVar7 = plVar6[0x12];
    *(undefined4 *)(lVar7 + lVar8 * 0x18) = 0x33;
LAB_1400ad9ac:
    *(int *)(lVar7 + 4 + lVar8 * 0x18) = iVar17;
LAB_1400ad9b1:
    *(undefined4 *)(lVar7 + 8 + lVar8 * 0x18) = param_6;
    *(undefined4 *)(lVar7 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar7 + 0x10 + lVar8 * 0x18) = 0;
  }
  else {
    local_48 = FUN_1400535b0((longlong)plVar6,0x33,iVar14,0,0);
    if (uVar16 == 0x36) goto LAB_1400ad956;
LAB_1400ad8ed:
    if (uVar16 == 0x37) {
      iVar11 = (int)plVar6[0x13];
      lVar8 = (longlong)iVar11;
      if (iVar11 < *(int *)((longlong)plVar6 + 0x9c)) {
        *(int *)(plVar6 + 0x13) = iVar11 + 1;
        lVar7 = plVar6[0x12];
        *(undefined4 *)(lVar7 + lVar8 * 0x18) = 0x32;
        goto LAB_1400ad9ac;
      }
      uVar13 = 0x32;
LAB_1400ad9ed:
      iVar11 = iVar17;
LAB_1400ada05:
      FUN_1400535b0((longlong)plVar6,uVar13,iVar11,param_6,0);
    }
    else if (uVar16 == 0x39) {
      iVar11 = (int)plVar6[0x13];
      lVar8 = (longlong)iVar11;
      if (*(int *)((longlong)plVar6 + 0x9c) <= iVar11) {
        uVar13 = 0xb;
        iVar11 = 0;
        goto LAB_1400ada05;
      }
      *(int *)(plVar6 + 0x13) = iVar11 + 1;
      lVar7 = plVar6[0x12];
      *(undefined8 *)(lVar7 + lVar8 * 0x18) = 0xb;
      goto LAB_1400ad9b1;
    }
  }
  iVar11 = (int)plVar6[0x13];
  lVar8 = (longlong)iVar11;
  if (iVar11 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar11 + 1;
    lVar7 = plVar6[0x12];
    *(undefined8 *)(lVar7 + lVar8 * 0x18) = 0xb;
    *(int *)(lVar7 + 8 + lVar8 * 0x18) = iVar5;
    *(undefined4 *)(lVar7 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar7 + 0x10 + lVar8 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0xb,0,iVar5,0);
  }
  iVar11 = (int)plVar6[0x13];
  if (*(char *)(*plVar6 + 99) == '\0') {
    iVar10 = iVar11 + -1;
    if (-1 < local_48) {
      iVar10 = local_48;
    }
    puVar12 = (undefined1 *)((longlong)iVar10 * 0x18 + plVar6[0x12]);
  }
  else {
    puVar12 = &DAT_14011eb68;
  }
  *(int *)(puVar12 + 8) = iVar11;
  if (iVar11 < *(int *)((longlong)plVar6 + 0x9c)) {
    lVar7 = (longlong)iVar11;
    *(int *)(plVar6 + 0x13) = iVar11 + 1;
    lVar8 = plVar6[0x12];
    *(undefined4 *)(lVar8 + lVar7 * 0x18) = 0x32;
    *(int *)(lVar8 + 4 + lVar7 * 0x18) = iVar17;
    *(undefined4 *)(lVar8 + 8 + lVar7 * 0x18) = param_6;
    *(undefined4 *)(lVar8 + 0xc + lVar7 * 0x18) = 0;
    *(undefined8 *)(lVar8 + 0x10 + lVar7 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x32,iVar17,param_6,0);
  }
  if (1 < uVar16 - 0x37) {
    if (*(char *)(*plVar6 + 99) == '\0') {
      puVar12 = (undefined1 *)(plVar6[0x12] + (longlong)(int)plVar6[0x13] * 0x18 + -0x18);
    }
    else {
      puVar12 = &DAT_14011eb68;
    }
    *(int *)(puVar12 + 8) = iVar5;
  }
LAB_1400adb44:
  FUN_140073cc0(plVar6,0x74,0,iVar18,0,(longlong *)&DAT_1400fd294,0xffffffff);
  iVar5 = (int)plVar6[0x13];
  uVar13 = (undefined1)uVar16;
  if (iVar5 < *(int *)((longlong)plVar6 + 0x9c)) {
    lVar7 = (longlong)iVar5;
    *(int *)(plVar6 + 0x13) = iVar5 + 1;
    lVar8 = plVar6[0x12];
    *(undefined4 *)(lVar8 + lVar7 * 0x18) = 0x39;
    *(int *)(lVar8 + 4 + lVar7 * 0x18) = iVar18;
    *(undefined4 *)(lVar8 + 8 + lVar7 * 0x18) = 0;
    *(int *)(lVar8 + 0xc + lVar7 * 0x18) = iVar14;
    *(undefined8 *)(lVar8 + 0x10 + lVar7 * 0x18) = 0;
  }
  else {
    iVar5 = FUN_1400535b0((longlong)plVar6,0x39,iVar18,0,iVar14);
  }
  if (param_2 == 0x39) {
    iVar18 = (int)plVar6[0x13];
    lVar8 = (longlong)iVar18;
    if (iVar18 < *(int *)((longlong)plVar6 + 0x9c)) {
      *(int *)(plVar6 + 0x13) = iVar18 + 1;
      lVar7 = plVar6[0x12];
      *(undefined1 *)(lVar7 + lVar8 * 0x18) = uVar13;
      *(undefined2 *)(lVar7 + 2 + lVar8 * 0x18) = 0;
      *(int *)(lVar7 + 4 + lVar8 * 0x18) = iVar17;
      *(undefined4 *)(lVar7 + 8 + lVar8 * 0x18) = param_6;
      *(int *)(lVar7 + 0xc + lVar8 * 0x18) = iVar14;
      *(undefined8 *)(lVar7 + 0x10 + lVar8 * 0x18) = 0;
      *(undefined1 *)(lVar7 + 1 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar6,uVar13,iVar17,param_6,iVar14);
    }
  }
  bVar19 = bVar19 & 1 | 0x6a;
  iVar18 = (int)plVar6[0x13];
  lVar8 = (longlong)iVar18;
  if (iVar18 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar18 + 1;
    lVar7 = plVar6[0x12];
    *(byte *)(lVar7 + lVar8 * 0x18) = bVar19;
    *(undefined2 *)(lVar7 + 2 + lVar8 * 0x18) = 0;
    *(undefined4 *)(lVar7 + 4 + lVar8 * 0x18) = param_4;
    *(int *)(lVar7 + 8 + lVar8 * 0x18) = iVar14;
    *(int *)(lVar7 + 0xc + lVar8 * 0x18) = iVar14;
    *(undefined8 *)(lVar7 + 0x10 + lVar8 * 0x18) = 0;
    *(undefined1 *)(lVar7 + 1 + lVar8 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,bVar19,param_4,iVar14,iVar14);
  }
  iVar18 = (int)plVar6[0x13];
  if (*(char *)(*plVar6 + 99) == '\0') {
    iVar11 = iVar18 + -1;
    if (-1 < iVar5) {
      iVar11 = iVar5;
    }
    puVar12 = (undefined1 *)((longlong)iVar11 * 0x18 + plVar6[0x12]);
  }
  else {
    puVar12 = &DAT_14011eb68;
  }
  *(int *)(puVar12 + 8) = iVar18;
  if (iVar18 < *(int *)((longlong)plVar6 + 0x9c)) {
    lVar7 = (longlong)iVar18;
    *(int *)(plVar6 + 0x13) = iVar18 + 1;
    lVar8 = plVar6[0x12];
    *(undefined1 *)(lVar8 + lVar7 * 0x18) = uVar13;
    *(undefined2 *)(lVar8 + 2 + lVar7 * 0x18) = 0;
    *(int *)(lVar8 + 4 + lVar7 * 0x18) = iVar17;
    *(undefined4 *)(lVar8 + 8 + lVar7 * 0x18) = param_6;
    *(int *)(lVar8 + 0xc + lVar7 * 0x18) = iVar14;
    *(undefined8 *)(lVar8 + 0x10 + lVar7 * 0x18) = 0;
    *(undefined1 *)(lVar8 + 1 + lVar7 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,uVar13,iVar17,param_6,iVar14);
  }
  puVar9 = FUN_140055ee0(puVar2,*(byte **)(lVar3 + 8));
  if (puVar9 == (undefined8 *)0x0) {
    puVar9 = *(undefined8 **)(*puVar2 + 0x10);
  }
  if (*(char *)(*plVar6 + 99) == '\0') {
    lVar3 = plVar6[0x12];
    lVar8 = plVar6[0x13];
    *(undefined1 *)(lVar3 + -0x17 + (longlong)(int)lVar8 * 0x18) = 0xfe;
    *(undefined8 **)(lVar3 + -8 + (longlong)(int)lVar8 * 0x18) = puVar9;
  }
  iVar18 = (int)plVar6[0x13];
  if (0 < (longlong)iVar18) {
    *(undefined2 *)(plVar6[0x12] + -0x16 + (longlong)iVar18 * 0x18) = 0x80;
  }
  plVar4 = (longlong *)plVar6[3];
  iVar15 = -iVar15;
  if (*(int *)((longlong)plVar4 + 0x44) + (int)plVar4[9] < 0) {
    FUN_14007fcb0(plVar4,(longlong)plVar6,iVar15);
  }
  else {
    *(int *)(plVar4[10] + (longlong)iVar15 * 4) = iVar18;
  }
  if (iVar14 != 0) {
    bVar19 = *(byte *)((longlong)puVar2 + 0x1f);
    if ((ulonglong)bVar19 < 8) {
      *(byte *)((longlong)puVar2 + 0x1f) = bVar19 + 1;
      *(int *)((longlong)puVar2 + (ulonglong)bVar19 * 4 + 200) = iVar14;
    }
  }
  if (iVar17 != 0) {
    bVar19 = *(byte *)((longlong)puVar2 + 0x1f);
    if ((ulonglong)bVar19 < 8) {
      *(byte *)((longlong)puVar2 + 0x1f) = bVar19 + 1;
      *(int *)((longlong)puVar2 + (ulonglong)bVar19 * 4 + 200) = iVar17;
    }
  }
  return;
}

