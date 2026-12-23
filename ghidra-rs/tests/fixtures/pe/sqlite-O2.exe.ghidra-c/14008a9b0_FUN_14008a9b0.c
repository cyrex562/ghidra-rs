
void FUN_14008a9b0(ulonglong *param_1,undefined8 *param_2,int param_3)

{
  ushort uVar1;
  undefined8 *puVar2;
  longlong *plVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  longlong *plVar9;
  longlong *plVar10;
  longlong lVar11;
  longlong lVar12;
  ulonglong *puVar13;
  undefined1 *puVar14;
  int iVar15;
  undefined4 uVar16;
  ulonglong uVar17;
  int iVar18;
  int iVar19;
  uint local_64;
  ulonglong local_60;
  int local_58;
  int local_54;
  ulonglong local_50;
  ulonglong local_48;
  
  puVar2 = (undefined8 *)param_2[3];
  uVar5 = *(uint *)((longlong)param_1 + 0x34);
  *(uint *)((longlong)param_1 + 0x34) = uVar5 + 2;
  uVar17 = *param_1;
  if (param_2[6] == 0) {
    iVar15 = -0x8000;
  }
  else {
    plVar9 = (longlong *)(*(longlong *)(uVar17 + 0x20) + 0x18);
    iVar15 = -1;
    do {
      iVar15 = iVar15 + 1;
      lVar12 = *plVar9;
      plVar9 = plVar9 + 4;
    } while (lVar12 != param_2[6]);
  }
  if (((*(code **)(uVar17 + 0x1f8) != (code *)0x0) && (*(char *)(uVar17 + 0xc5) == '\0')) &&
     (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
    uVar8 = (**(code **)(uVar17 + 0x1f8))
                      (*(undefined8 *)(uVar17 + 0x200),0x1b,*param_2,0,
                       *(undefined8 *)(*(longlong *)(uVar17 + 0x20) + (longlong)iVar15 * 0x20),
                       param_1[0x2a]);
    if (uVar8 == 1) {
      uVar16 = 0x17;
LAB_14008b327:
      FUN_1400117e0((longlong *)param_1);
      *(undefined4 *)(param_1 + 3) = uVar16;
      return;
    }
    if ((uVar8 & 0xfffffffd) != 0) {
      uVar16 = 1;
      goto LAB_14008b327;
    }
    if (uVar8 != 0) {
      return;
    }
  }
  if ((iVar15 != 1) &&
     (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + (longlong)iVar15 * 0x20) + 0x11)
      != '\0')) {
    FUN_1400745f0((longlong *)param_1,iVar15,*(int *)(puVar2 + 5),'\x01',*puVar2);
  }
  plVar9 = (longlong *)param_1[2];
  if (plVar9 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar9 = FUN_1400119b0((longlong *)param_1);
    if (plVar9 == (longlong *)0x0) {
      return;
    }
  }
  local_60 = CONCAT44(local_60._4_4_,param_3);
  if (param_3 < 0) {
    param_3 = *(int *)(param_2 + 0xb);
  }
  local_58 = param_3;
  plVar10 = (longlong *)FUN_140074710(param_1,(longlong)param_2);
  uVar8 = *(uint *)((longlong)param_1 + 0x34);
  local_48 = (ulonglong)uVar8;
  *(uint *)((longlong)param_1 + 0x34) = uVar8 + 1;
  uVar1 = *(ushort *)((longlong)param_2 + 0x5e);
  if (plVar10 != (longlong *)0x0) {
    *(int *)plVar10 = (int)*plVar10 + 1;
  }
  FUN_140073cc0(plVar9,0x75,uVar8,0,(uint)uVar1,plVar10,0xfffffff7);
  FUN_1400741f0(param_1,uVar5,iVar15,puVar2,100);
  iVar6 = (int)plVar9[0x13];
  local_50 = (ulonglong)uVar5;
  if (iVar6 < *(int *)((longlong)plVar9 + 0x9c)) {
    lVar11 = (longlong)iVar6;
    *(int *)(plVar9 + 0x13) = iVar6 + 1;
    lVar12 = plVar9[0x12];
    *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x26;
    *(uint *)(lVar12 + 4 + lVar11 * 0x18) = uVar5;
    puVar2 = (undefined8 *)(lVar12 + 8 + lVar11 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    iVar6 = FUN_1400535b0((longlong)plVar9,0x26,uVar5,0,0);
  }
  if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
    iVar19 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar19;
  }
  else {
    bVar4 = *(char *)((longlong)param_1 + 0x1f) - 1;
    *(byte *)((longlong)param_1 + 0x1f) = bVar4;
    iVar19 = *(int *)((longlong)param_1 + (ulonglong)bVar4 * 4 + 200);
  }
  puVar13 = (ulonglong *)param_1[0x14];
  if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
    puVar13 = param_1;
  }
  *(undefined1 *)(puVar13 + 4) = 1;
  FUN_14008b730(param_1,(longlong)param_2,(int)local_50,iVar19,0,&local_64,0,0);
  iVar7 = (int)plVar9[0x13];
  lVar12 = (longlong)iVar7;
  if (iVar7 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar7 + 1;
    lVar11 = plVar9[0x12];
    *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x89;
    *(int *)(lVar11 + 4 + lVar12 * 0x18) = (int)local_48;
    *(int *)(lVar11 + 8 + lVar12 * 0x18) = iVar19;
    *(undefined4 *)(lVar11 + 0xc + lVar12 * 0x18) = 0;
    *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,0x89,(int)local_48,iVar19,0);
  }
  if (local_64 != 0) {
    uVar17 = param_1[2];
    plVar3 = *(longlong **)(uVar17 + 0x18);
    if (*(int *)((longlong)plVar3 + 0x44) + (int)plVar3[9] < 0) {
      FUN_14007fcb0(plVar3,uVar17,~local_64);
    }
    else {
      *(undefined4 *)(plVar3[10] + (longlong)(int)~local_64 * 4) = *(undefined4 *)(uVar17 + 0x98);
    }
  }
  iVar7 = (int)plVar9[0x13];
  lVar12 = (longlong)iVar7;
  if (iVar7 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar7 + 1;
    lVar11 = plVar9[0x12];
    *(undefined4 *)(lVar11 + lVar12 * 0x18) = 5;
    *(int *)(lVar11 + 4 + lVar12 * 0x18) = (int)local_50;
    *(int *)(lVar11 + 8 + lVar12 * 0x18) = iVar6 + 1;
    *(undefined4 *)(lVar11 + 0xc + lVar12 * 0x18) = 0;
    *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,5,(int)local_50,iVar6 + 1,0);
  }
  iVar7 = (int)plVar9[0x13];
  if (*(char *)(*plVar9 + 99) == '\0') {
    iVar18 = iVar7 + -1;
    if (-1 < iVar6) {
      iVar18 = iVar6;
    }
    puVar14 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar9[0x12]);
  }
  else {
    puVar14 = &DAT_14011eb68;
  }
  iVar6 = (int)local_50;
  iVar18 = iVar6 + 1;
  *(int *)(puVar14 + 8) = iVar7;
  if ((int)local_60 < 0) {
    if (iVar7 < *(int *)((longlong)plVar9 + 0x9c)) {
      lVar11 = (longlong)iVar7;
      *(int *)(plVar9 + 0x13) = iVar7 + 1;
      lVar12 = plVar9[0x12];
      *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x8f;
      *(int *)(lVar12 + 4 + lVar11 * 0x18) = local_58;
      *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar15;
      *(undefined4 *)(lVar12 + 0xc + lVar11 * 0x18) = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar9,0x8f,local_58,iVar15,0);
    }
    iVar6 = (int)local_50;
  }
  local_54 = iVar18;
  FUN_140073cc0(plVar9,0x65,iVar18,local_58,iVar15,plVar10,0xfffffff7);
  uVar5 = *(uint *)(plVar9 + 0x13);
  uVar17 = (ulonglong)(int)uVar5;
  if (0 < (longlong)uVar17) {
    *(ushort *)(plVar9[0x12] + -0x16 + uVar17 * 0x18) = (ushort)(-1 < (int)local_60) << 4 | 1;
  }
  if ((int)uVar5 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(uint *)(plVar9 + 0x13) = uVar5 + 1;
    lVar12 = plVar9[0x12];
    *(undefined4 *)(lVar12 + uVar17 * 0x18) = 0x24;
    *(int *)(lVar12 + 4 + uVar17 * 0x18) = (int)local_48;
    puVar2 = (undefined8 *)(lVar12 + 8 + uVar17 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
    if (*(char *)((longlong)param_2 + 0x62) != '\0') goto LAB_14008ae23;
LAB_14008ae8c:
    puVar13 = (ulonglong *)param_1[0x14];
    if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
      puVar13 = param_1;
    }
    *(undefined1 *)((longlong)puVar13 + 0x21) = 1;
    iVar7 = (int)plVar9[0x13];
    iVar15 = iVar7;
    if (*(int *)((longlong)plVar9 + 0x9c) <= iVar7) goto LAB_14008aeb3;
  }
  else {
    uVar5 = FUN_1400535b0((longlong)plVar9,0x24,(int)local_48,0,0);
    uVar17 = (ulonglong)uVar5;
    if (*(char *)((longlong)param_2 + 0x62) == '\0') goto LAB_14008ae8c;
LAB_14008ae23:
    iVar6 = (int)plVar9[0x13];
    if (iVar6 < *(int *)((longlong)plVar9 + 0x9c)) {
      *(int *)(plVar9 + 0x13) = iVar6 + 1;
      lVar12 = plVar9[0x12];
      puVar2 = (undefined8 *)(lVar12 + (longlong)iVar6 * 0x18);
      *puVar2 = 0xb;
      puVar2[1] = 1;
      *(undefined8 *)(lVar12 + 0x10 + (longlong)iVar6 * 0x18) = 0;
    }
    else {
      iVar6 = FUN_1400535b0((longlong)plVar9,0xb,0,1,0);
    }
    iVar15 = (int)plVar9[0x13];
    uVar1 = *(ushort *)((longlong)param_2 + 0x5e);
    if (iVar15 < *(int *)((longlong)plVar9 + 0x9c)) {
      lVar11 = (longlong)iVar15;
      *(int *)(plVar9 + 0x13) = iVar15 + 1;
      lVar12 = plVar9[0x12];
      *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x82;
      *(int *)(lVar12 + 4 + lVar11 * 0x18) = (int)local_48;
      *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar6;
      *(int *)(lVar12 + 0xc + lVar11 * 0x18) = iVar19;
      *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
      iVar7 = iVar15;
    }
    else {
      local_60 = uVar17;
      iVar7 = FUN_1400535b0((longlong)plVar9,0x82,(int)local_48,iVar6,iVar19);
      uVar17 = local_60;
    }
    uVar5 = (uint)uVar17;
    if (*(char *)(*plVar9 + 99) == '\0') {
      lVar12 = plVar9[0x12];
      *(undefined1 *)(lVar12 + 1 + (longlong)iVar7 * 0x18) = 0xfd;
      *(uint *)(lVar12 + 0x10 + (longlong)iVar7 * 0x18) = (uint)uVar1;
    }
    FUN_14008ba50((longlong *)param_1,2,(longlong)param_2);
    iVar7 = (int)plVar9[0x13];
    if (*(char *)(*plVar9 + 99) == '\0') {
      iVar18 = iVar7 + -1;
      if (-1 < iVar6) {
        iVar18 = iVar6;
      }
      puVar14 = (undefined1 *)((longlong)iVar18 * 0x18 + plVar9[0x12]);
    }
    else {
      puVar14 = &DAT_14011eb68;
    }
    iVar6 = (int)local_50;
    *(int *)(puVar14 + 8) = iVar7;
    if (*(int *)((longlong)plVar9 + 0x9c) <= iVar7) {
LAB_14008aeb3:
      FUN_1400535b0((longlong)plVar9,0x83,(int)local_48,iVar19,local_54);
      goto LAB_14008b031;
    }
  }
  *(int *)(plVar9 + 0x13) = iVar7 + 1;
  lVar12 = plVar9[0x12];
  lVar11 = (longlong)iVar7;
  *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x83;
  *(int *)(lVar12 + 4 + lVar11 * 0x18) = (int)local_48;
  *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar19;
  *(int *)(lVar12 + 0xc + lVar11 * 0x18) = local_54;
  *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
LAB_14008b031:
  iVar7 = local_54;
  if ((*(byte *)((longlong)param_2 + 0x65) & 2) == 0) {
    iVar18 = (int)plVar9[0x13];
    lVar12 = (longlong)iVar18;
    if (iVar18 < *(int *)((longlong)plVar9 + 0x9c)) {
      *(int *)(plVar9 + 0x13) = iVar18 + 1;
      lVar11 = plVar9[0x12];
      *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x87;
      *(int *)(lVar11 + 4 + lVar12 * 0x18) = local_54;
      puVar2 = (undefined8 *)(lVar11 + 8 + lVar12 * 0x18);
      *puVar2 = 0;
      puVar2[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar9,0x87,local_54,0,0);
    }
  }
  iVar18 = (int)plVar9[0x13];
  lVar12 = (longlong)iVar18;
  if (iVar18 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar18 + 1;
    lVar11 = plVar9[0x12];
    *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x88;
    *(int *)(lVar11 + 4 + lVar12 * 0x18) = iVar7;
    *(int *)(lVar11 + 8 + lVar12 * 0x18) = iVar19;
    *(undefined4 *)(lVar11 + 0xc + lVar12 * 0x18) = 0;
    *(undefined8 *)(lVar11 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,0x88,iVar7,iVar19,0);
  }
  iVar18 = (int)plVar9[0x13];
  if (0 < (longlong)iVar18) {
    *(undefined2 *)(plVar9[0x12] + -0x16 + (longlong)iVar18 * 0x18) = 0x10;
  }
  if (iVar19 != 0) {
    bVar4 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar4 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar4 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar4 * 4 + 200) = iVar19;
      iVar18 = (int)plVar9[0x13];
    }
  }
  if (iVar18 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar18 + 1;
    lVar12 = plVar9[0x12];
    lVar11 = (longlong)iVar18;
    *(undefined4 *)(lVar12 + lVar11 * 0x18) = 3;
    *(int *)(lVar12 + 4 + lVar11 * 0x18) = (int)local_48;
    *(int *)(lVar12 + 8 + lVar11 * 0x18) = iVar15;
    *(undefined4 *)(lVar12 + 0xc + lVar11 * 0x18) = 0;
    *(undefined8 *)(lVar12 + 0x10 + lVar11 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,3,(int)local_48,iVar15,0);
  }
  iVar15 = (int)plVar9[0x13];
  if (*(char *)(*plVar9 + 99) == '\0') {
    uVar8 = iVar15 - 1;
    if (-1 < (int)uVar5) {
      uVar8 = uVar5;
    }
    puVar14 = (undefined1 *)((longlong)(int)uVar8 * 0x18 + plVar9[0x12]);
  }
  else {
    puVar14 = &DAT_14011eb68;
  }
  *(int *)(puVar14 + 8) = iVar15;
  if (iVar15 < *(int *)((longlong)plVar9 + 0x9c)) {
    lVar11 = (longlong)iVar15;
    *(int *)(plVar9 + 0x13) = iVar15 + 1;
    lVar12 = plVar9[0x12];
    *(undefined4 *)(lVar12 + lVar11 * 0x18) = 0x78;
    *(int *)(lVar12 + 4 + lVar11 * 0x18) = iVar6;
    puVar2 = (undefined8 *)(lVar12 + 8 + lVar11 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,0x78,iVar6,0,0);
  }
  iVar15 = (int)plVar9[0x13];
  lVar12 = (longlong)iVar15;
  if (iVar15 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar15 + 1;
    lVar11 = plVar9[0x12];
    *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x78;
    *(int *)(lVar11 + 4 + lVar12 * 0x18) = iVar7;
    puVar2 = (undefined8 *)(lVar11 + 8 + lVar12 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,0x78,iVar7,0,0);
  }
  iVar15 = (int)plVar9[0x13];
  lVar12 = (longlong)iVar15;
  if (iVar15 < *(int *)((longlong)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar15 + 1;
    lVar11 = plVar9[0x12];
    *(undefined4 *)(lVar11 + lVar12 * 0x18) = 0x78;
    *(int *)(lVar11 + 4 + lVar12 * 0x18) = (int)local_48;
    puVar2 = (undefined8 *)(lVar11 + 8 + lVar12 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar9,0x78,(int)local_48,0,0);
  }
  return;
}

