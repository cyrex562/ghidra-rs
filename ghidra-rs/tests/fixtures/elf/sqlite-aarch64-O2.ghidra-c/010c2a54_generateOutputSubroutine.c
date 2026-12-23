
int generateOutputSubroutine
              (long *param_1,long param_2,long param_3,byte *param_4,undefined4 param_5,int param_6,
              int *param_7,undefined4 param_8)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  byte bVar5;
  char cVar6;
  int iVar7;
  int iVar8;
  long *plVar9;
  undefined8 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 *puVar13;
  long lVar14;
  undefined1 *puVar15;
  undefined8 *puVar16;
  long *plVar17;
  int iVar18;
  
  plVar17 = (long *)param_1[2];
  iVar2 = *(int *)((long)param_1 + 0x44);
  iVar3 = (int)plVar17[0x13];
  iVar18 = iVar2 + -1;
  *(int *)((long)param_1 + 0x44) = iVar18;
  if (param_6 != 0) {
    if (iVar3 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar3 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar3 + 1;
      *puVar13 = 0x14;
      puVar13[1] = param_6;
      *(undefined8 *)(puVar13 + 2) = 0;
      *(undefined8 *)(puVar13 + 4) = 0;
      uVar1 = *(undefined4 *)(param_3 + 0xc);
      uVar11 = *(undefined4 *)(param_3 + 0x10);
      iVar8 = iVar3;
    }
    else {
      iVar8 = growOp3(plVar17,0x14,param_6,0,0);
      uVar1 = *(undefined4 *)(param_3 + 0xc);
      uVar11 = *(undefined4 *)(param_3 + 0x10);
    }
    if (param_7 != (int *)0x0) {
      *param_7 = *param_7 + 1;
    }
    iVar7 = sqlite3VdbeAddOp4(plVar17,0x58,uVar1,param_6 + 1,uVar11,param_7,0xfffffff7);
    iVar4 = (int)plVar17[0x13];
    iVar7 = iVar7 + 2;
    if (iVar4 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar4 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar4 + 1;
      *puVar13 = 0x10;
      puVar13[1] = iVar7;
      puVar13[2] = iVar18;
      puVar13[3] = iVar7;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x10,iVar7,iVar2 + -1,iVar7);
    }
    iVar7 = (int)plVar17[0x13];
    if (*(char *)(*plVar17 + 99) == '\0') {
      iVar4 = iVar7 + -1;
      if (-1 < iVar8) {
        iVar4 = iVar8;
      }
      puVar15 = (undefined1 *)(plVar17[0x12] + (long)iVar4 * 0x18);
    }
    else {
      puVar15 = &sqlite3VdbeGetOp_dummy;
    }
    uVar1 = *(undefined4 *)(param_3 + 0xc);
    iVar8 = *(int *)(param_3 + 0x10);
    iVar4 = *(int *)((long)plVar17 + 0x9c);
    *(int *)(puVar15 + 8) = iVar7;
    if (iVar7 < iVar4) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar7 + 1;
      *puVar13 = 0x4e;
      puVar13[1] = uVar1;
      puVar13[2] = param_6 + 1;
      puVar13[3] = iVar8 + -1;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x4e,uVar1,param_6 + 1);
    }
    iVar8 = (int)plVar17[0x13];
    if (iVar8 < *(int *)((long)plVar17 + 0x9c)) {
      puVar16 = (undefined8 *)(plVar17[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar8 + 1;
      *puVar16 = 0x100000046;
      *(int *)(puVar16 + 1) = param_6;
      *(undefined4 *)((long)puVar16 + 0xc) = 0;
      puVar16[2] = 0;
    }
    else {
      growOp3(plVar17,0x46,1,param_6,0);
    }
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return 0;
  }
  iVar8 = *(int *)(param_2 + 0xc);
  if (0 < iVar8) {
    iVar7 = (int)plVar17[0x13];
    if (iVar7 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar7 + 1;
      *puVar13 = 0x31;
      puVar13[1] = iVar8;
      puVar13[2] = iVar18;
      puVar13[3] = 1;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x31,iVar8,iVar2 + -1,1);
    }
  }
  bVar5 = *param_4;
  if (bVar5 < 0xc) {
    if (bVar5 == 10) {
      plVar9 = (long *)param_1[2];
      uVar11 = *(undefined4 *)(param_4 + 4);
      uVar1 = *(undefined4 *)(param_3 + 0xc);
      uVar12 = *(undefined4 *)(param_3 + 0x10);
      iVar18 = (int)plVar9[0x13];
      if (*(int *)((long)plVar9 + 0x9c) <= iVar18) {
        uVar10 = 0x4d;
        goto LAB_010c30fc;
      }
      puVar13 = (undefined4 *)(plVar9[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar9 + 0x13) = iVar18 + 1;
      *puVar13 = 0x4d;
      puVar13[1] = uVar1;
      puVar13[2] = uVar11;
      puVar13[3] = uVar12;
    }
    else {
      if (bVar5 == 0xb) {
        if (*(char *)((long)param_1 + 0x1f) == '\0') {
          iVar18 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar18;
        }
        else {
          bVar5 = *(char *)((long)param_1 + 0x1f) - 1;
          *(byte *)((long)param_1 + 0x1f) = bVar5;
          iVar18 = *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200);
        }
        sqlite3VdbeAddOp4(plVar17,0x5f,*(undefined4 *)(param_3 + 0xc),
                          *(undefined4 *)(param_3 + 0x10),iVar18,*(undefined8 *)(param_4 + 0x18),
                          *(undefined4 *)(param_3 + 0x10));
        iVar8 = (int)plVar17[0x13];
        uVar1 = *(undefined4 *)(param_3 + 0xc);
        uVar11 = *(undefined4 *)(param_3 + 0x10);
        uVar12 = *(undefined4 *)(param_4 + 4);
        if (iVar8 < *(int *)((long)plVar17 + 0x9c)) {
          puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar8 * 0x18);
          *(int *)(plVar17 + 0x13) = iVar8 + 1;
          *puVar13 = 0x88;
          puVar13[1] = uVar12;
          puVar13[2] = iVar18;
          puVar13[3] = uVar1;
          *(undefined8 *)(puVar13 + 4) = 0;
        }
        else {
          iVar8 = growOp3(plVar17,0x88,uVar12,iVar18);
        }
        if (*(char *)(*plVar17 + 99) == '\0') {
          lVar14 = plVar17[0x12] + (long)iVar8 * 0x18;
          *(undefined1 *)(lVar14 + 1) = 0xfd;
          *(undefined4 *)(lVar14 + 0x10) = uVar11;
        }
        goto joined_r0x010c3008;
      }
LAB_010c2d54:
      iVar18 = (int)plVar17[0x13];
      uVar1 = *(undefined4 *)(param_3 + 0xc);
      uVar11 = *(undefined4 *)(param_3 + 0x10);
      if (*(int *)((long)plVar17 + 0x9c) <= iVar18) {
        uVar10 = 0x52;
        goto LAB_010c30f8;
      }
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar18 + 1;
      *puVar13 = 0x52;
      puVar13[1] = uVar1;
      puVar13[2] = uVar11;
      puVar13[3] = 0;
    }
    *(undefined8 *)(puVar13 + 4) = 0;
  }
  else {
    if (bVar5 == 0xd) {
      iVar18 = *(int *)(param_4 + 0xc);
      if (iVar18 == 0) {
        iVar8 = *(int *)(param_3 + 0x10);
        if (iVar8 == 1) {
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            iVar18 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar18;
          }
          else {
            bVar5 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar5;
            iVar18 = *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200);
          }
        }
        else if ((int)param_1[5] < iVar8) {
          iVar18 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = (int)param_1[7] + iVar8;
        }
        else {
          iVar18 = *(int *)((long)param_1 + 0x2c);
          *(int *)(param_1 + 5) = (int)param_1[5] - iVar8;
          *(int *)((long)param_1 + 0x2c) = iVar18 + iVar8;
        }
        *(int *)(param_4 + 0xc) = iVar18;
        *(int *)(param_4 + 0x10) = iVar8;
      }
      lVar14 = param_1[2];
      uVar1 = *(undefined4 *)(param_3 + 0xc);
      uVar11 = *(undefined4 *)(param_3 + 0x10);
      iVar8 = *(int *)(lVar14 + 0x98);
      if (iVar8 < *(int *)(lVar14 + 0x9c)) {
        puVar13 = (undefined4 *)(*(long *)(lVar14 + 0x90) + (long)iVar8 * 0x18);
        *(int *)(lVar14 + 0x98) = iVar8 + 1;
        *puVar13 = 0x4d;
        puVar13[1] = uVar1;
        puVar13[2] = iVar18;
        puVar13[3] = uVar11;
        *(undefined8 *)(puVar13 + 4) = 0;
      }
      else {
        growOp3(lVar14,0x4d);
      }
      iVar18 = (int)plVar17[0x13];
      uVar1 = *(undefined4 *)(param_4 + 4);
      if (iVar18 < *(int *)((long)plVar17 + 0x9c)) {
        puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar17 + 0x13) = iVar18 + 1;
        *puVar13 = 0xe;
        puVar13[1] = uVar1;
        *(undefined8 *)(puVar13 + 2) = 0;
        *(undefined8 *)(puVar13 + 4) = 0;
        goto LAB_010c3104;
      }
      uVar10 = 0xe;
      uVar11 = 0;
LAB_010c30f8:
      uVar12 = 0;
      plVar9 = plVar17;
LAB_010c30fc:
      growOp3(plVar9,uVar10,uVar1,uVar11,uVar12);
      goto LAB_010c3104;
    }
    if (bVar5 != 0xc) goto LAB_010c2d54;
    cVar6 = *(char *)((long)param_1 + 0x1f);
    if (cVar6 == '\0') {
      iVar18 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar18;
LAB_010c2ecc:
      iVar8 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar8;
    }
    else {
      *(byte *)((long)param_1 + 0x1f) = cVar6 - 1U;
      iVar18 = *(int *)((long)param_1 + (ulong)(byte)(cVar6 - 1U) * 4 + 200);
      if (cVar6 == '\x01') goto LAB_010c2ecc;
      *(byte *)((long)param_1 + 0x1f) = cVar6 - 2U;
      iVar8 = *(int *)((long)param_1 + (ulong)(byte)(cVar6 - 2U) * 4 + 200);
    }
    iVar7 = (int)plVar17[0x13];
    uVar1 = *(undefined4 *)(param_3 + 0xc);
    uVar11 = *(undefined4 *)(param_3 + 0x10);
    if (iVar7 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar7 + 1;
      *puVar13 = 0x5f;
      puVar13[1] = uVar1;
      puVar13[2] = uVar11;
      puVar13[3] = iVar18;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x5f,uVar1,uVar11,iVar18);
    }
    iVar7 = (int)plVar17[0x13];
    uVar1 = *(undefined4 *)(param_4 + 4);
    if (iVar7 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar7 + 1;
      *puVar13 = 0x7d;
      puVar13[1] = uVar1;
      puVar13[2] = iVar8;
      puVar13[3] = 0;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x7d,uVar1,iVar8,0);
    }
    iVar7 = (int)plVar17[0x13];
    uVar1 = *(undefined4 *)(param_4 + 4);
    if (iVar7 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar7 + 1;
      *puVar13 = 0x7e;
      puVar13[1] = uVar1;
      puVar13[2] = iVar18;
      puVar13[3] = iVar8;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x7e,uVar1,iVar18,iVar8);
    }
    if (0 < (int)*(uint *)(plVar17 + 0x13)) {
      *(undefined2 *)(plVar17[0x12] + (ulong)*(uint *)(plVar17 + 0x13) * 0x18 + -0x16) = 8;
    }
    if (iVar8 != 0) {
      bVar5 = *(byte *)((long)param_1 + 0x1f);
      if (bVar5 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar5 + 1;
        *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200) = iVar8;
      }
    }
joined_r0x010c3008:
    if (iVar18 != 0) {
      bVar5 = *(byte *)((long)param_1 + 0x1f);
      if (bVar5 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar5 + 1;
        *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200) = iVar18;
      }
    }
  }
LAB_010c3104:
  iVar18 = *(int *)(param_2 + 8);
  if (iVar18 != 0) {
    iVar8 = (int)plVar17[0x13];
    if (iVar8 < *(int *)((long)plVar17 + 0x9c)) {
      puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar17 + 0x13) = iVar8 + 1;
      *puVar13 = 0x3c;
      puVar13[1] = iVar18;
      puVar13[2] = param_8;
      puVar13[3] = 0;
      *(undefined8 *)(puVar13 + 4) = 0;
    }
    else {
      growOp3(plVar17,0x3c,iVar18,param_8,0);
    }
  }
  lVar14 = plVar17[3];
  if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
    resizeResolveLabel(lVar14,plVar17);
    iVar18 = (int)plVar17[0x13];
  }
  else {
    iVar18 = (int)plVar17[0x13];
    *(int *)(*(long *)(lVar14 + 0x50) + (long)-iVar2 * 4) = iVar18;
  }
  if (iVar18 < *(int *)((long)plVar17 + 0x9c)) {
    puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar18 * 0x18);
    *(int *)(plVar17 + 0x13) = iVar18 + 1;
    *puVar13 = 0x42;
    puVar13[1] = param_5;
    *(undefined8 *)(puVar13 + 2) = 0;
    *(undefined8 *)(puVar13 + 4) = 0;
  }
  else {
    growOp3(plVar17,0x42,param_5,0,0);
  }
  return iVar3;
}

