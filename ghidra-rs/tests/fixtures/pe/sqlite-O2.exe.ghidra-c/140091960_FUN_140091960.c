
void FUN_140091960(ulonglong *param_1,longlong param_2)

{
  char cVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  char *pcVar4;
  ulonglong uVar5;
  int iVar6;
  longlong *plVar7;
  longlong lVar8;
  longlong lVar9;
  int *piVar10;
  longlong lVar11;
  longlong lVar12;
  undefined1 uVar13;
  int iVar14;
  int iVar15;
  
  lVar11 = *(longlong *)(param_2 + 0x70);
  uVar2 = **(undefined4 **)(*(longlong *)(*(longlong *)(param_2 + 0x28) + 0x30) + 0x20);
  plVar7 = (longlong *)param_1[2];
  if (plVar7 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar7 = FUN_1400119b0((longlong *)param_1);
  }
  uVar3 = *(undefined4 *)(lVar11 + 0x58);
  iVar14 = (int)plVar7[0x13];
  lVar8 = (longlong)iVar14;
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar9 = plVar7[0x12];
    *(undefined4 *)(lVar9 + lVar8 * 0x18) = 0x73;
    *(undefined4 *)(lVar9 + 4 + lVar8 * 0x18) = uVar3;
    *(undefined4 *)(lVar9 + 8 + lVar8 * 0x18) = uVar2;
    *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x73,uVar3,uVar2,0);
  }
  iVar14 = *(int *)(lVar11 + 0x58);
  iVar15 = (int)plVar7[0x13];
  lVar8 = (longlong)iVar15;
  if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar15 + 1;
    lVar9 = plVar7[0x12];
    *(undefined4 *)(lVar9 + lVar8 * 0x18) = 0x70;
    *(int *)(lVar9 + 4 + lVar8 * 0x18) = iVar14 + 1;
    *(int *)(lVar9 + 8 + lVar8 * 0x18) = iVar14;
    *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x70,iVar14 + 1,iVar14,0);
  }
  iVar14 = *(int *)(lVar11 + 0x58);
  iVar15 = (int)plVar7[0x13];
  lVar8 = (longlong)iVar15;
  if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar15 + 1;
    lVar9 = plVar7[0x12];
    *(undefined4 *)(lVar9 + lVar8 * 0x18) = 0x70;
    *(int *)(lVar9 + 4 + lVar8 * 0x18) = iVar14 + 2;
    *(int *)(lVar9 + 8 + lVar8 * 0x18) = iVar14;
    *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x70,iVar14 + 2,iVar14,0);
  }
  iVar14 = *(int *)(lVar11 + 0x58);
  iVar15 = (int)plVar7[0x13];
  lVar8 = (longlong)iVar15;
  if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar15 + 1;
    lVar9 = plVar7[0x12];
    *(undefined4 *)(lVar9 + lVar8 * 0x18) = 0x70;
    *(int *)(lVar9 + 4 + lVar8 * 0x18) = iVar14 + 3;
    *(int *)(lVar9 + 8 + lVar8 * 0x18) = iVar14;
    *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x70,iVar14 + 3,iVar14,0);
  }
  if (*(int **)(lVar11 + 0x10) != (int *)0x0) {
    iVar14 = (int)param_1[7] + 1;
    iVar6 = (int)param_1[7] + **(int **)(lVar11 + 0x10);
    *(int *)(lVar11 + 0x6c) = iVar14;
    *(int *)(param_1 + 7) = iVar6;
    iVar15 = (int)plVar7[0x13];
    lVar8 = (longlong)iVar15;
    if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar15 + 1;
      lVar9 = plVar7[0x12];
      *(undefined8 *)(lVar9 + lVar8 * 0x18) = 0x49;
      *(int *)(lVar9 + 8 + lVar8 * 0x18) = iVar14;
      *(int *)(lVar9 + 0xc + lVar8 * 0x18) = iVar6;
      *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x49,0,iVar14,iVar6);
    }
  }
  iVar15 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar15;
  *(int *)(lVar11 + 0x80) = iVar15;
  iVar14 = (int)plVar7[0x13];
  lVar8 = (longlong)iVar14;
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar9 = plVar7[0x12];
    *(undefined8 *)(lVar9 + lVar8 * 0x18) = 0x100000046;
    *(int *)(lVar9 + 8 + lVar8 * 0x18) = iVar15;
    *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
    *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
    cVar1 = *(char *)(lVar11 + 0x24);
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x46,1,iVar15,0);
    cVar1 = *(char *)(lVar11 + 0x24);
  }
  if (cVar1 == '\0') {
    lVar8 = lVar11;
    do {
      if (((*(byte *)(*(longlong *)(lVar8 + 0x50) + 5) & 0x10) == 0) ||
         (*(char *)(lVar8 + 0x21) == 'Z')) {
        pcVar4 = *(char **)(*(longlong *)(lVar8 + 0x50) + 0x38);
        if ((pcVar4 == "nth_value") || (pcVar4 == "first_value")) {
          uVar5 = param_1[7];
          *(int *)(lVar8 + 0x68) = (int)uVar5 + 1;
          iVar14 = *(int *)((longlong)param_1 + 0x34);
          *(int *)((longlong)param_1 + 0x34) = iVar14 + 1;
          *(int *)(lVar8 + 100) = iVar14;
          *(int *)(param_1 + 7) = (int)uVar5 + 2;
LAB_140091d5f:
          iVar15 = *(int *)(lVar11 + 0x58);
          iVar6 = (int)plVar7[0x13];
          lVar9 = (longlong)iVar6;
          if (iVar6 < *(int *)((longlong)plVar7 + 0x9c)) {
            *(int *)(plVar7 + 0x13) = iVar6 + 1;
            lVar12 = plVar7[0x12];
            *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x70;
            *(int *)(lVar12 + 4 + lVar9 * 0x18) = iVar14;
            goto LAB_140091ec0;
          }
          uVar13 = 0x70;
          goto LAB_140091ce0;
        }
        if ((pcVar4 == "lead") || (pcVar4 == "lag")) {
          iVar14 = *(int *)((longlong)param_1 + 0x34);
          *(int *)((longlong)param_1 + 0x34) = iVar14 + 1;
          *(int *)(lVar8 + 100) = iVar14;
          goto LAB_140091d5f;
        }
      }
      else {
        piVar10 = (int *)FUN_140091270(param_1,*(uint **)(*(longlong *)(lVar8 + 0x70) + 0x20),0,0);
        iVar14 = *(int *)((longlong)param_1 + 0x34);
        *(int *)((longlong)param_1 + 0x34) = iVar14 + 1;
        *(int *)(lVar8 + 100) = iVar14;
        uVar5 = param_1[7];
        *(int *)(lVar8 + 0x68) = (int)uVar5 + 1;
        *(int *)(param_1 + 7) = (int)uVar5 + 3;
        if ((piVar10 != (int *)0x0) &&
           (*(char *)(*(longlong *)(*(longlong *)(lVar8 + 0x50) + 0x38) + 1) == 'i')) {
          **(undefined1 **)(piVar10 + 6) = 1;
          iVar14 = *(int *)(lVar8 + 100);
        }
        iVar15 = (int)plVar7[0x13];
        lVar9 = (longlong)iVar15;
        if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
          *(int *)(plVar7 + 0x13) = iVar15 + 1;
          lVar12 = plVar7[0x12];
          *(undefined4 *)(lVar12 + lVar9 * 0x18) = 0x73;
          *(int *)(lVar12 + 4 + lVar9 * 0x18) = iVar14;
          *(undefined8 *)(lVar12 + 8 + lVar9 * 0x18) = 2;
          *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar7,0x73,iVar14,2,0);
        }
        if (*(char *)(*plVar7 + 99) == '\0') {
          lVar9 = plVar7[0x12];
          lVar12 = plVar7[0x13];
          *(undefined1 *)(lVar9 + -0x17 + (longlong)(int)lVar12 * 0x18) = 0xf7;
          *(int **)(lVar9 + -8 + (longlong)(int)lVar12 * 0x18) = piVar10;
        }
        else if (*(longlong *)(*plVar7 + 0x300) == 0) {
          FUN_14002fee0(piVar10);
        }
        iVar15 = *(int *)(lVar8 + 0x68) + 1;
        iVar14 = (int)plVar7[0x13];
        lVar9 = (longlong)iVar14;
        if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
          *(int *)(plVar7 + 0x13) = iVar14 + 1;
          lVar12 = plVar7[0x12];
          *(undefined8 *)(lVar12 + lVar9 * 0x18) = 0x46;
LAB_140091ec0:
          *(int *)(lVar12 + 8 + lVar9 * 0x18) = iVar15;
          *(undefined4 *)(lVar12 + 0xc + lVar9 * 0x18) = 0;
          *(undefined8 *)(lVar12 + 0x10 + lVar9 * 0x18) = 0;
        }
        else {
          uVar13 = 0x46;
          iVar14 = 0;
LAB_140091ce0:
          FUN_1400535b0((longlong)plVar7,uVar13,iVar14,iVar15,0);
        }
      }
      lVar8 = *(longlong *)(lVar8 + 0x40);
    } while (lVar8 != 0);
  }
  else {
    uVar5 = param_1[7];
    iVar14 = (int)uVar5 + 1;
    *(int *)(lVar11 + 0x84) = iVar14;
    iVar15 = (int)uVar5 + 2;
    *(int *)(param_1 + 7) = iVar15;
    *(int *)(lVar11 + 0x88) = iVar15;
    iVar15 = *(int *)((longlong)param_1 + 0x34);
    *(int *)((longlong)param_1 + 0x34) = iVar15 + 1;
    *(int *)(lVar11 + 100) = iVar15;
    iVar15 = (int)plVar7[0x13];
    lVar8 = (longlong)iVar15;
    if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar15 + 1;
      lVar9 = plVar7[0x12];
      *(undefined8 *)(lVar9 + lVar8 * 0x18) = 0x100000046;
      *(int *)(lVar9 + 8 + lVar8 * 0x18) = iVar14;
      *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x46,1,iVar14,0);
    }
    uVar2 = *(undefined4 *)(lVar11 + 0x88);
    iVar14 = (int)plVar7[0x13];
    lVar8 = (longlong)iVar14;
    if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar14 + 1;
      lVar9 = plVar7[0x12];
      *(undefined8 *)(lVar9 + lVar8 * 0x18) = 0x46;
      *(undefined4 *)(lVar9 + 8 + lVar8 * 0x18) = uVar2;
      *(undefined4 *)(lVar9 + 0xc + lVar8 * 0x18) = 0;
      *(undefined8 *)(lVar9 + 0x10 + lVar8 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x46,0,uVar2,0);
    }
    uVar2 = *(undefined4 *)(lVar11 + 0x58);
    uVar3 = *(undefined4 *)(lVar11 + 100);
    iVar14 = (int)plVar7[0x13];
    lVar11 = (longlong)iVar14;
    if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar14 + 1;
      lVar8 = plVar7[0x12];
      *(undefined4 *)(lVar8 + lVar11 * 0x18) = 0x70;
      *(undefined4 *)(lVar8 + 4 + lVar11 * 0x18) = uVar3;
      *(undefined4 *)(lVar8 + 8 + lVar11 * 0x18) = uVar2;
      *(undefined4 *)(lVar8 + 0xc + lVar11 * 0x18) = 0;
      *(undefined8 *)(lVar8 + 0x10 + lVar11 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x70,uVar3,uVar2,0);
    }
  }
  return;
}

