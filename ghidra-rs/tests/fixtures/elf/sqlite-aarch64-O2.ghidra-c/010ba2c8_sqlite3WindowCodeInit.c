
void sqlite3WindowCodeInit(long *param_1,long param_2)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  char cVar5;
  long lVar6;
  undefined8 uVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int *piVar11;
  char *pcVar12;
  long lVar13;
  undefined4 *puVar14;
  undefined8 *puVar15;
  long *plVar16;
  long lVar17;
  long lVar18;
  
  plVar16 = (long *)param_1[2];
  lVar18 = *(long *)(param_2 + 0x70);
  uVar3 = **(undefined4 **)(*(long *)(*(long *)(param_2 + 0x28) + 0x30) + 0x20);
  if (plVar16 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar16 = (long *)sqlite3VdbeCreate(param_1);
  }
  iVar9 = (int)plVar16[0x13];
  uVar4 = *(undefined4 *)(lVar18 + 0x58);
  if (iVar9 < *(int *)((long)plVar16 + 0x9c)) {
    puVar14 = (undefined4 *)(plVar16[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar9 + 1;
    *puVar14 = 0x73;
    puVar14[1] = uVar4;
    puVar14[2] = uVar3;
    puVar14[3] = 0;
    *(undefined8 *)(puVar14 + 4) = 0;
  }
  else {
    growOp3(plVar16,0x73,uVar4,uVar3,0);
  }
  iVar9 = (int)plVar16[0x13];
  iVar10 = *(int *)(lVar18 + 0x58);
  if (iVar9 < *(int *)((long)plVar16 + 0x9c)) {
    puVar14 = (undefined4 *)(plVar16[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar9 + 1;
    *puVar14 = 0x70;
    puVar14[1] = iVar10 + 1;
    puVar14[2] = iVar10;
    puVar14[3] = 0;
    *(undefined8 *)(puVar14 + 4) = 0;
  }
  else {
    growOp3(plVar16,0x70,iVar10 + 1,iVar10,0);
  }
  iVar9 = (int)plVar16[0x13];
  iVar10 = *(int *)(lVar18 + 0x58);
  if (iVar9 < *(int *)((long)plVar16 + 0x9c)) {
    puVar14 = (undefined4 *)(plVar16[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar9 + 1;
    *puVar14 = 0x70;
    puVar14[1] = iVar10 + 2;
    puVar14[2] = iVar10;
    puVar14[3] = 0;
    *(undefined8 *)(puVar14 + 4) = 0;
  }
  else {
    growOp3(plVar16,0x70,iVar10 + 2,iVar10,0);
  }
  iVar9 = (int)plVar16[0x13];
  iVar10 = *(int *)(lVar18 + 0x58);
  if (iVar9 < *(int *)((long)plVar16 + 0x9c)) {
    puVar14 = (undefined4 *)(plVar16[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar9 + 1;
    *puVar14 = 0x70;
    puVar14[1] = iVar10 + 3;
    puVar14[2] = iVar10;
    puVar14[3] = 0;
    *(undefined8 *)(puVar14 + 4) = 0;
    piVar11 = *(int **)(lVar18 + 0x10);
  }
  else {
    growOp3(plVar16,0x70,iVar10 + 3,iVar10,0);
    piVar11 = *(int **)(lVar18 + 0x10);
  }
  if (piVar11 != (int *)0x0) {
    iVar8 = (int)plVar16[0x13];
    iVar2 = *(int *)((long)plVar16 + 0x9c);
    iVar9 = (int)param_1[7] + 1;
    iVar10 = (int)param_1[7] + *piVar11;
    *(int *)(lVar18 + 0x6c) = iVar9;
    *(int *)(param_1 + 7) = iVar10;
    if (iVar8 < iVar2) {
      puVar15 = (undefined8 *)(plVar16[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar8 + 1;
      *puVar15 = 0x49;
      *(int *)(puVar15 + 1) = iVar9;
      *(int *)((long)puVar15 + 0xc) = iVar10;
      puVar15[2] = 0;
    }
    else {
      growOp3(plVar16,0x49,0);
    }
  }
  iVar10 = (int)plVar16[0x13];
  iVar8 = *(int *)((long)plVar16 + 0x9c);
  iVar9 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar9;
  *(int *)(lVar18 + 0x80) = iVar9;
  if (iVar10 < iVar8) {
    puVar15 = (undefined8 *)(plVar16[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar10 + 1;
    *puVar15 = 0x100000046;
    *(int *)(puVar15 + 1) = iVar9;
    *(undefined4 *)((long)puVar15 + 0xc) = 0;
    puVar15[2] = 0;
    cVar5 = *(char *)(lVar18 + 0x24);
  }
  else {
    growOp3(plVar16,0x46,1,iVar9,0);
    cVar5 = *(char *)(lVar18 + 0x24);
  }
  if (cVar5 == '\0') {
    lVar17 = lVar18;
    do {
      if (((*(byte *)(*(long *)(lVar17 + 0x50) + 5) >> 4 & 1) == 0) ||
         (*(char *)(lVar17 + 0x21) == 'Z')) {
        pcVar12 = *(char **)(*(long *)(lVar17 + 0x50) + 0x38);
        if ((pcVar12 == "nth_value") || (pcVar12 == "first_value")) {
          iVar8 = *(int *)((long)param_1 + 0x34);
          lVar13 = param_1[7];
          iVar10 = (int)plVar16[0x13];
          iVar2 = *(int *)((long)plVar16 + 0x9c);
          iVar9 = *(int *)(lVar18 + 0x58);
          *(int *)(lVar17 + 0x68) = (int)lVar13 + 1;
          *(int *)(lVar17 + 100) = iVar8;
          *(int *)((long)param_1 + 0x34) = iVar8 + 1;
          *(int *)(param_1 + 7) = (int)lVar13 + 2;
          if (iVar10 < iVar2) {
LAB_010ba5e8:
            puVar15 = (undefined8 *)(plVar16[0x12] + (long)iVar10 * 0x18);
            *(int *)(plVar16 + 0x13) = iVar10 + 1;
            *(undefined4 *)puVar15 = 0x70;
            *(int *)((long)puVar15 + 4) = iVar8;
            goto LAB_010ba600;
          }
        }
        else {
          if ((pcVar12 != "lead") && (pcVar12 != "lag")) goto LAB_010ba608;
          iVar10 = (int)plVar16[0x13];
          iVar2 = *(int *)((long)plVar16 + 0x9c);
          iVar8 = *(int *)((long)param_1 + 0x34);
          iVar9 = *(int *)(lVar18 + 0x58);
          *(int *)(lVar17 + 100) = iVar8;
          *(int *)((long)param_1 + 0x34) = iVar8 + 1;
          if (iVar10 < iVar2) goto LAB_010ba5e8;
        }
        uVar7 = 0x70;
LAB_010ba7cc:
        growOp3(plVar16,uVar7,iVar8,iVar9,0);
      }
      else {
        lVar6 = sqlite3KeyInfoFromExprList
                          (param_1,*(undefined8 *)(*(long *)(lVar17 + 0x70) + 0x20),0,0);
        iVar9 = *(int *)((long)param_1 + 0x34);
        lVar13 = param_1[7];
        *(int *)(lVar17 + 100) = iVar9;
        *(int *)(lVar17 + 0x68) = (int)lVar13 + 1;
        *(int *)((long)param_1 + 0x34) = iVar9 + 1;
        *(int *)(param_1 + 7) = (int)lVar13 + 3;
        if ((lVar6 != 0) && (*(char *)(*(long *)(*(long *)(lVar17 + 0x50) + 0x38) + 1) == 'i')) {
          **(undefined1 **)(lVar6 + 0x18) = 1;
          iVar9 = *(int *)(lVar17 + 100);
        }
        iVar10 = (int)plVar16[0x13];
        if (iVar10 < *(int *)((long)plVar16 + 0x9c)) {
          puVar14 = (undefined4 *)(plVar16[0x12] + (long)iVar10 * 0x18);
          *(int *)(plVar16 + 0x13) = iVar10 + 1;
          *puVar14 = 0x73;
          puVar14[1] = iVar9;
          *(undefined8 *)(puVar14 + 2) = 2;
          *(undefined8 *)(puVar14 + 4) = 0;
        }
        else {
          growOp3(plVar16,0x73,iVar9,2,0);
        }
        if (*(char *)(*plVar16 + 99) == '\0') {
          lVar13 = plVar16[0x12] + (long)(int)plVar16[0x13] * 0x18;
          *(undefined1 *)(lVar13 + -0x17) = 0xf7;
          *(long *)(lVar13 + -8) = lVar6;
        }
        else if (*(long *)(*plVar16 + 0x2f8) == 0) {
          sqlite3KeyInfoUnref(lVar6);
        }
        iVar10 = (int)plVar16[0x13];
        iVar9 = *(int *)(lVar17 + 0x68) + 1;
        if (*(int *)((long)plVar16 + 0x9c) <= iVar10) {
          uVar7 = 0x46;
          iVar8 = 0;
          goto LAB_010ba7cc;
        }
        puVar15 = (undefined8 *)(plVar16[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar16 + 0x13) = iVar10 + 1;
        *puVar15 = 0x46;
LAB_010ba600:
        *(int *)(puVar15 + 1) = iVar9;
        *(undefined4 *)((long)puVar15 + 0xc) = 0;
        puVar15[2] = 0;
      }
LAB_010ba608:
      lVar17 = *(long *)(lVar17 + 0x40);
    } while (lVar17 != 0);
  }
  else {
    iVar8 = *(int *)((long)param_1 + 0x34);
    iVar9 = (int)param_1[7] + 2;
    iVar10 = (int)param_1[7] + 1;
    iVar2 = (int)plVar16[0x13];
    iVar1 = *(int *)((long)plVar16 + 0x9c);
    *(int *)(param_1 + 7) = iVar9;
    *(int *)(lVar18 + 0x84) = iVar10;
    *(int *)(lVar18 + 0x88) = iVar9;
    *(int *)((long)param_1 + 0x34) = iVar8 + 1;
    *(int *)(lVar18 + 100) = iVar8;
    if (iVar2 < iVar1) {
      puVar15 = (undefined8 *)(plVar16[0x12] + (long)iVar2 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar2 + 1;
      *puVar15 = 0x100000046;
      *(int *)(puVar15 + 1) = iVar10;
      *(undefined4 *)((long)puVar15 + 0xc) = 0;
      puVar15[2] = 0;
    }
    else {
      growOp3(plVar16,0x46,1,iVar10,0);
    }
    iVar9 = (int)plVar16[0x13];
    uVar3 = *(undefined4 *)(lVar18 + 0x88);
    if (iVar9 < *(int *)((long)plVar16 + 0x9c)) {
      puVar15 = (undefined8 *)(plVar16[0x12] + (long)iVar9 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar9 + 1;
      *puVar15 = 0x46;
      *(undefined4 *)(puVar15 + 1) = uVar3;
      *(undefined4 *)((long)puVar15 + 0xc) = 0;
      puVar15[2] = 0;
    }
    else {
      growOp3(plVar16,0x46,0,uVar3,0);
    }
    iVar9 = (int)plVar16[0x13];
    uVar3 = *(undefined4 *)(lVar18 + 100);
    uVar4 = *(undefined4 *)(lVar18 + 0x58);
    if (*(int *)((long)plVar16 + 0x9c) <= iVar9) {
      growOp3(plVar16,0x70,uVar3,uVar4,0);
      return;
    }
    puVar14 = (undefined4 *)(plVar16[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar9 + 1;
    *puVar14 = 0x70;
    puVar14[1] = uVar3;
    puVar14[2] = uVar4;
    puVar14[3] = 0;
    *(undefined8 *)(puVar14 + 4) = 0;
  }
  return;
}

