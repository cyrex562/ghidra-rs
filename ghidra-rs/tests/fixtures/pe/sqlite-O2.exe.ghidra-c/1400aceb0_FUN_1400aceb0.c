
int FUN_1400aceb0(undefined8 *param_1,int param_2,int param_3,int param_4)

{
  undefined8 *puVar1;
  char cVar2;
  char cVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  ulonglong *puVar7;
  longlong lVar8;
  longlong *plVar9;
  byte bVar10;
  int iVar11;
  longlong lVar12;
  longlong lVar13;
  int iVar14;
  uint uVar15;
  longlong lVar16;
  undefined4 uVar17;
  int iVar18;
  undefined4 uVar19;
  int iVar20;
  int local_50;
  
  puVar7 = (ulonglong *)*param_1;
  lVar13 = param_1[1];
  lVar8 = param_1[2];
  cVar2 = *(char *)(lVar13 + 0x20);
  iVar18 = *(int *)((longlong)puVar7 + 0x44);
  iVar14 = iVar18 + -1;
  *(int *)((longlong)puVar7 + 0x44) = iVar14;
  if ((param_2 == 2) && (*(char *)(lVar13 + 0x21) == 'Z')) {
    return 0;
  }
  if (param_3 < 1) {
LAB_1400acfdf:
    local_50 = 0;
    if (param_2 == 1) {
LAB_1400acfec:
      if (*(int *)(lVar13 + 0x84) == 0) {
        FUN_1400ab590(param_1,0);
      }
    }
  }
  else {
    local_50 = *(int *)(lVar8 + 0x98);
    if (cVar2 != 'Y') {
      if (local_50 < *(int *)(lVar8 + 0x9c)) {
        lVar12 = (longlong)local_50;
        *(int *)(lVar8 + 0x98) = local_50 + 1;
        lVar16 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar16 + lVar12 * 0x18) = 0x31;
        *(int *)(lVar16 + 4 + lVar12 * 0x18) = param_3;
        *(int *)(lVar16 + 8 + lVar12 * 0x18) = iVar14;
        *(undefined4 *)(lVar16 + 0xc + lVar12 * 0x18) = 1;
        *(undefined8 *)(lVar16 + 0x10 + lVar12 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar8,0x31,param_3,iVar14,1);
      }
      goto LAB_1400acfdf;
    }
    if (param_2 != 2) {
      FUN_1400ad7a0(param_1,0x36,*(undefined4 *)((longlong)param_1 + 0x3c),param_3,
                    *(undefined4 *)((longlong)param_1 + 0x34),iVar14);
      if (param_2 != 1) goto LAB_1400ad024;
      goto LAB_1400acfec;
    }
    if (*(char *)(lVar13 + 0x21) == 'V') {
      uVar17 = *(undefined4 *)((longlong)param_1 + 0x2c);
      uVar19 = *(undefined4 *)((longlong)param_1 + 0x34);
      uVar15 = 0x37;
    }
    else {
      uVar19 = *(undefined4 *)((longlong)param_1 + 0x2c);
      uVar17 = *(undefined4 *)((longlong)param_1 + 0x34);
      uVar15 = 0x39;
    }
    FUN_1400ad7a0(param_1,uVar15,uVar19,param_3,uVar17,iVar14);
  }
LAB_1400ad024:
  iVar4 = *(int *)(lVar8 + 0x98);
  lVar16 = (longlong)iVar4;
  if (((param_3 != 0) && (*(char *)(lVar13 + 0x21) == *(char *)(lVar13 + 0x22))) &&
     (*(char *)(lVar13 + 0x20) == 'Y')) {
    cVar3 = *(char *)((longlong)puVar7 + 0x1f);
    if (cVar3 == '\0') {
      iVar11 = (int)puVar7[7] + 1;
      *(int *)(puVar7 + 7) = iVar11;
LAB_1400ad0e8:
      iVar20 = (int)puVar7[7] + 1;
      *(int *)(puVar7 + 7) = iVar20;
      if (param_2 != 2) goto LAB_1400ad088;
LAB_1400ad0fa:
      uVar17 = *(undefined4 *)((longlong)param_1 + 0x2c);
      if (iVar4 < *(int *)(lVar8 + 0x9c)) {
        *(int *)(lVar8 + 0x98) = iVar4 + 1;
        lVar12 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x85;
        *(undefined4 *)(lVar12 + 4 + lVar16 * 0x18) = uVar17;
        *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar11;
        *(undefined4 *)(lVar12 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar8,0x85,uVar17,iVar11,0);
      }
      uVar17 = *(undefined4 *)((longlong)param_1 + 0x3c);
      iVar5 = *(int *)(lVar8 + 0x98);
      lVar16 = (longlong)iVar5;
      if (iVar5 < *(int *)(lVar8 + 0x9c)) {
        *(int *)(lVar8 + 0x98) = iVar5 + 1;
        lVar12 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x85;
        *(undefined4 *)(lVar12 + 4 + lVar16 * 0x18) = uVar17;
        *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar20;
        *(undefined4 *)(lVar12 + 0xc + lVar16 * 0x18) = 0;
        *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(lVar8,0x85,uVar17,iVar20,0);
      }
      iVar5 = *(int *)(lVar8 + 0x98);
      lVar16 = (longlong)iVar5;
      if (iVar5 < *(int *)(lVar8 + 0x9c)) {
        *(int *)(lVar8 + 0x98) = iVar5 + 1;
        lVar12 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x39;
        *(int *)(lVar12 + 4 + lVar16 * 0x18) = iVar20;
        goto LAB_1400ad248;
      }
      iVar5 = iVar20;
LAB_1400ad26e:
      FUN_1400535b0(lVar8,0x39,iVar5,iVar14,iVar11);
    }
    else {
      bVar10 = cVar3 - 1;
      *(byte *)((longlong)puVar7 + 0x1f) = bVar10;
      iVar11 = *(int *)((longlong)puVar7 + (ulonglong)bVar10 * 4 + 200);
      if (bVar10 == 0) goto LAB_1400ad0e8;
      *(byte *)((longlong)puVar7 + 0x1f) = cVar3 - 2U;
      iVar20 = *(int *)((longlong)puVar7 + (ulonglong)(byte)(cVar3 - 2U) * 4 + 200);
      if (param_2 == 2) goto LAB_1400ad0fa;
LAB_1400ad088:
      if (*(int *)(param_1 + 5) != 0) {
        uVar17 = *(undefined4 *)((longlong)param_1 + 0x3c);
        if (iVar4 < *(int *)(lVar8 + 0x9c)) {
          *(int *)(lVar8 + 0x98) = iVar4 + 1;
          lVar12 = *(longlong *)(lVar8 + 0x90);
          *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x85;
          *(undefined4 *)(lVar12 + 4 + lVar16 * 0x18) = uVar17;
          *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar11;
          *(undefined4 *)(lVar12 + 0xc + lVar16 * 0x18) = 0;
          *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
        }
        else {
          FUN_1400535b0(lVar8,0x85,uVar17,iVar11,0);
        }
        iVar5 = *(int *)(param_1 + 5);
        iVar6 = *(int *)(lVar8 + 0x98);
        lVar16 = (longlong)iVar6;
        if (*(int *)(lVar8 + 0x9c) <= iVar6) {
          goto LAB_1400ad26e;
        }
        *(int *)(lVar8 + 0x98) = iVar6 + 1;
        lVar12 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x39;
        *(int *)(lVar12 + 4 + lVar16 * 0x18) = iVar5;
LAB_1400ad248:
        *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar14;
        *(int *)(lVar12 + 0xc + lVar16 * 0x18) = iVar11;
        *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
      }
    }
    if (iVar11 != 0) {
      bVar10 = *(byte *)((longlong)puVar7 + 0x1f);
      if ((ulonglong)bVar10 < 8) {
        *(byte *)((longlong)puVar7 + 0x1f) = bVar10 + 1;
        *(int *)((longlong)puVar7 + (ulonglong)bVar10 * 4 + 200) = iVar11;
      }
    }
    if (iVar20 != 0) {
      bVar10 = *(byte *)((longlong)puVar7 + 0x1f);
      if ((ulonglong)bVar10 < 8) {
        *(byte *)((longlong)puVar7 + 0x1f) = bVar10 + 1;
        *(int *)((longlong)puVar7 + (ulonglong)bVar10 * 4 + 200) = iVar20;
      }
    }
  }
  if (param_2 == 2) {
    uVar17 = *(undefined4 *)((longlong)param_1 + 0x2c);
    uVar19 = *(undefined4 *)(param_1 + 6);
    iVar11 = *(int *)(lVar13 + 0x84);
    if (iVar11 != 0) goto LAB_1400ad32f;
    iVar11 = *(int *)(param_1 + 4);
    uVar15 = 1;
LAB_1400ad3b8:
    FUN_1400adf30(param_1,lVar13,uVar17,uVar15,iVar11);
    iVar11 = *(int *)((longlong)param_1 + 0x24);
joined_r0x0001400ad39c:
    if (param_2 == iVar11) {
LAB_1400ad3c4:
      iVar11 = *(int *)(lVar8 + 0x98);
      lVar16 = (longlong)iVar11;
      if (iVar11 < *(int *)(lVar8 + 0x9c)) {
        *(int *)(lVar8 + 0x98) = iVar11 + 1;
        lVar12 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x80;
        *(undefined4 *)(lVar12 + 4 + lVar16 * 0x18) = uVar17;
        puVar1 = (undefined8 *)(lVar12 + 8 + lVar16 * 0x18);
        *puVar1 = 0;
        puVar1[1] = 0;
      }
      else {
        FUN_1400535b0(lVar8,0x80,uVar17,0,0);
      }
      if (0 < (longlong)*(int *)(lVar8 + 0x98)) {
        *(undefined2 *)
         (*(longlong *)(lVar8 + 0x90) + -0x16 + (longlong)*(int *)(lVar8 + 0x98) * 0x18) = 2;
      }
    }
  }
  else {
    if (param_2 != 1) {
      uVar17 = *(undefined4 *)((longlong)param_1 + 0x3c);
      uVar19 = *(undefined4 *)(param_1 + 8);
      if (*(int *)(lVar13 + 0x84) == 0) {
        iVar11 = *(int *)(param_1 + 4);
        uVar15 = 0;
        goto LAB_1400ad3b8;
      }
      iVar11 = *(int *)(lVar13 + 0x88);
LAB_1400ad32f:
      iVar20 = *(int *)(lVar8 + 0x98);
      lVar16 = (longlong)iVar20;
      if (iVar20 < *(int *)(lVar8 + 0x9c)) {
        *(int *)(lVar8 + 0x98) = iVar20 + 1;
        lVar12 = *(longlong *)(lVar8 + 0x90);
        *(undefined4 *)(lVar12 + lVar16 * 0x18) = 0x54;
        *(int *)(lVar12 + 4 + lVar16 * 0x18) = iVar11;
        *(undefined8 *)(lVar12 + 8 + lVar16 * 0x18) = 1;
        *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
        iVar11 = *(int *)((longlong)param_1 + 0x24);
      }
      else {
        FUN_1400535b0(lVar8,0x54,iVar11,1,0);
        iVar11 = *(int *)((longlong)param_1 + 0x24);
      }
      goto joined_r0x0001400ad39c;
    }
    uVar17 = *(undefined4 *)((longlong)param_1 + 0x34);
    uVar19 = *(undefined4 *)(param_1 + 7);
    FUN_1400abae0(param_1);
    if (*(int *)((longlong)param_1 + 0x24) == 1) goto LAB_1400ad3c4;
  }
  iVar11 = *(int *)(lVar8 + 0x98);
  lVar16 = (longlong)iVar11;
  if (param_4 == 0) {
    iVar20 = iVar11 + (uint)(cVar2 != 'L') + 1;
    if (iVar11 < *(int *)(lVar8 + 0x9c)) {
      *(int *)(lVar8 + 0x98) = iVar11 + 1;
      lVar12 = *(longlong *)(lVar8 + 0x90);
      *(undefined4 *)(lVar12 + lVar16 * 0x18) = 5;
      *(undefined4 *)(lVar12 + 4 + lVar16 * 0x18) = uVar17;
      *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar20;
      *(undefined4 *)(lVar12 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(lVar8,5,uVar17,iVar20,0);
    }
    iVar11 = 0;
    if (cVar2 == 'L') goto LAB_1400ad6ec;
    iVar11 = *(int *)(lVar8 + 0x98);
    lVar16 = (longlong)iVar11;
    if (iVar11 < *(int *)(lVar8 + 0x9c)) {
      *(int *)(lVar8 + 0x98) = iVar11 + 1;
      lVar12 = *(longlong *)(lVar8 + 0x90);
      *(undefined8 *)(lVar12 + lVar16 * 0x18) = 0xb;
      *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar14;
      *(undefined4 *)(lVar12 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
      iVar11 = 0;
    }
    else {
      iVar11 = 0;
      FUN_1400535b0(lVar8,0xb,0,iVar14,0);
    }
  }
  else {
    if (iVar11 < *(int *)(lVar8 + 0x9c)) {
      *(int *)(lVar8 + 0x98) = iVar11 + 1;
      lVar12 = *(longlong *)(lVar8 + 0x90);
      *(undefined4 *)(lVar12 + lVar16 * 0x18) = 5;
      *(undefined4 *)(lVar12 + 4 + lVar16 * 0x18) = uVar17;
      *(int *)(lVar12 + 8 + lVar16 * 0x18) = iVar11 + 2;
      *(undefined4 *)(lVar12 + 0xc + lVar16 * 0x18) = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar16 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(lVar8,5,uVar17,iVar11 + 2,0);
    }
    iVar11 = *(int *)(lVar8 + 0x98);
    if (iVar11 < *(int *)(lVar8 + 0x9c)) {
      lVar12 = (longlong)iVar11;
      *(int *)(lVar8 + 0x98) = iVar11 + 1;
      lVar16 = *(longlong *)(lVar8 + 0x90);
      *(undefined1 *)(lVar16 + lVar12 * 0x18) = 0xb;
      puVar1 = (undefined8 *)(lVar16 + 1 + lVar12 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)(lVar16 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      iVar11 = FUN_1400535b0(lVar8,0xb,0,0,0);
    }
    if (cVar2 == 'L') goto LAB_1400ad6ec;
  }
  if (*(int **)(lVar13 + 0x18) == (int *)0x0) {
    iVar20 = 0;
    iVar14 = 0;
  }
  else {
    iVar20 = **(int **)(lVar13 + 0x18);
    if (iVar20 == 0) {
      iVar14 = 0;
    }
    else if (iVar20 == 1) {
      if (*(char *)((longlong)puVar7 + 0x1f) == '\0') {
        iVar14 = (int)puVar7[7] + 1;
        *(int *)(puVar7 + 7) = iVar14;
      }
      else {
        bVar10 = *(char *)((longlong)puVar7 + 0x1f) - 1;
        *(byte *)((longlong)puVar7 + 0x1f) = bVar10;
        iVar14 = *(int *)((longlong)puVar7 + (ulonglong)bVar10 * 4 + 200);
      }
      iVar20 = 1;
    }
    else if ((int)puVar7[5] < iVar20) {
      iVar14 = (int)puVar7[7] + 1;
      *(int *)(puVar7 + 7) = (int)puVar7[7] + iVar20;
    }
    else {
      iVar14 = *(int *)((longlong)puVar7 + 0x2c);
      *(int *)((longlong)puVar7 + 0x2c) = iVar20 + iVar14;
      *(int *)(puVar7 + 5) = (int)puVar7[5] - iVar20;
    }
  }
  FUN_1400ade30(param_1,uVar17,iVar14);
  FUN_1400acc90(puVar7,*(uint **)(lVar13 + 0x18),iVar14,uVar19,iVar4);
  if (iVar20 == 1) {
    if (iVar14 != 0) {
      bVar10 = *(byte *)((longlong)puVar7 + 0x1f);
      if ((ulonglong)bVar10 < 8) {
        *(byte *)((longlong)puVar7 + 0x1f) = bVar10 + 1;
        *(int *)((longlong)puVar7 + (ulonglong)bVar10 * 4 + 200) = iVar14;
      }
    }
  }
  else if ((int)puVar7[5] < iVar20) {
    *(int *)(puVar7 + 5) = iVar20;
    *(int *)((longlong)puVar7 + 0x2c) = iVar14;
  }
LAB_1400ad6ec:
  if (local_50 != 0) {
    iVar14 = *(int *)(lVar8 + 0x98);
    lVar13 = (longlong)iVar14;
    if (iVar14 < *(int *)(lVar8 + 0x9c)) {
      *(int *)(lVar8 + 0x98) = iVar14 + 1;
      lVar16 = *(longlong *)(lVar8 + 0x90);
      *(undefined8 *)(lVar16 + lVar13 * 0x18) = 0xb;
      *(int *)(lVar16 + 8 + lVar13 * 0x18) = local_50;
      *(undefined4 *)(lVar16 + 0xc + lVar13 * 0x18) = 0;
      *(undefined8 *)(lVar16 + 0x10 + lVar13 * 0x18) = 0;
    }
    else {
      FUN_1400535b0(lVar8,0xb,0,local_50,0);
    }
  }
  plVar9 = *(longlong **)(lVar8 + 0x18);
  iVar18 = -iVar18;
  if (*(int *)((longlong)plVar9 + 0x44) + (int)plVar9[9] < 0) {
    FUN_14007fcb0(plVar9,lVar8,iVar18);
  }
  else {
    *(undefined4 *)(plVar9[10] + (longlong)iVar18 * 4) = *(undefined4 *)(lVar8 + 0x98);
  }
  return iVar11;
}

