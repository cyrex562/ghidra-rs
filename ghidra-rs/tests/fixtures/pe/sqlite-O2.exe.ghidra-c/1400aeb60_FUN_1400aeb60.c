
int FUN_1400aeb60(ulonglong *param_1,int param_2,int param_3,int param_4,uint *param_5,int param_6)

{
  uint uVar1;
  longlong *plVar2;
  byte bVar3;
  int iVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong lVar7;
  undefined1 uVar8;
  int iVar9;
  uint *puVar10;
  int iVar11;
  ulonglong uVar12;
  int iVar13;
  
  if (param_2 == 1) {
    return 0;
  }
  uVar1 = *param_5;
  plVar2 = (longlong *)param_1[2];
  if (param_2 != 2) {
    if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
      iVar13 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar13;
    }
    else {
      bVar3 = *(char *)((longlong)param_1 + 0x1f) - 1;
      *(byte *)((longlong)param_1 + 0x1f) = bVar3;
      iVar13 = *(int *)((longlong)param_1 + (ulonglong)bVar3 * 4 + 200);
    }
    iVar4 = (int)plVar2[0x13];
    if (iVar4 < *(int *)((longlong)plVar2 + 0x9c)) {
      lVar7 = (longlong)iVar4;
      *(int *)(plVar2 + 0x13) = iVar4 + 1;
      lVar6 = plVar2[0x12];
      *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0x1f;
      *(int *)(lVar6 + 4 + lVar7 * 0x18) = param_3;
      *(int *)(lVar6 + 8 + lVar7 * 0x18) = param_4;
      *(int *)(lVar6 + 0xc + lVar7 * 0x18) = param_6;
      *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      iVar4 = FUN_1400535b0((longlong)plVar2,0x1f,param_3,param_4,param_6);
    }
    if (*(char *)(*plVar2 + 99) == '\0') {
      lVar6 = plVar2[0x12];
      *(undefined1 *)(lVar6 + 1 + (longlong)iVar4 * 0x18) = 0xfd;
      *(uint *)(lVar6 + 0x10 + (longlong)iVar4 * 0x18) = uVar1;
    }
    iVar4 = (int)plVar2[0x13];
    lVar6 = (longlong)iVar4;
    if (iVar4 < *(int *)((longlong)plVar2 + 0x9c)) {
      *(int *)(plVar2 + 0x13) = iVar4 + 1;
      lVar7 = plVar2[0x12];
      *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x5f;
      *(int *)(lVar7 + 4 + lVar6 * 0x18) = param_6;
      *(uint *)(lVar7 + 8 + lVar6 * 0x18) = uVar1;
      *(int *)(lVar7 + 0xc + lVar6 * 0x18) = iVar13;
      *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar2,0x5f,param_6,uVar1,iVar13);
    }
    iVar4 = (int)plVar2[0x13];
    if (iVar4 < *(int *)((longlong)plVar2 + 0x9c)) {
      lVar7 = (longlong)iVar4;
      *(int *)(plVar2 + 0x13) = iVar4 + 1;
      lVar6 = plVar2[0x12];
      *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0x88;
      *(int *)(lVar6 + 4 + lVar7 * 0x18) = param_3;
      *(int *)(lVar6 + 8 + lVar7 * 0x18) = iVar13;
      *(int *)(lVar6 + 0xc + lVar7 * 0x18) = param_6;
      *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      iVar4 = FUN_1400535b0((longlong)plVar2,0x88,param_3,iVar13,param_6);
    }
    if (*(char *)(*plVar2 + 99) == '\0') {
      lVar6 = plVar2[0x12];
      *(undefined1 *)(lVar6 + 1 + (longlong)iVar4 * 0x18) = 0xfd;
      *(uint *)(lVar6 + 0x10 + (longlong)iVar4 * 0x18) = uVar1;
    }
    if (0 < (longlong)(int)plVar2[0x13]) {
      *(undefined2 *)(plVar2[0x12] + -0x16 + (longlong)(int)plVar2[0x13] * 0x18) = 0x10;
    }
    if (iVar13 == 0) {
      return param_3;
    }
    bVar3 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar3 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar3 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar3 * 4 + 200) = iVar13;
      return param_3;
    }
    return param_3;
  }
  iVar13 = (int)param_1[7] + 1;
  *(uint *)(param_1 + 7) = (int)param_1[7] + uVar1;
  iVar4 = (int)plVar2[0x13];
  if ((int)uVar1 < 1) {
    if (*(int *)((longlong)plVar2 + 0x9c) <= iVar4) goto LAB_1400aedd9;
  }
  else {
    iVar9 = iVar4 + uVar1;
    puVar10 = param_5 + 2;
    uVar12 = 0;
    do {
      plVar5 = FUN_140055ee0(param_1,*(byte **)puVar10);
      iVar4 = (int)plVar2[0x13];
      lVar6 = (longlong)iVar4;
      iVar11 = (int)uVar12;
      if (uVar12 < uVar1 - 1) {
        if (*(int *)((longlong)plVar2 + 0x9c) <= iVar4) {
          uVar8 = 0x34;
          iVar4 = iVar9;
          goto LAB_1400aecdc;
        }
        *(int *)(plVar2 + 0x13) = iVar4 + 1;
        lVar7 = plVar2[0x12];
        *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x34;
        *(int *)(lVar7 + 4 + lVar6 * 0x18) = param_6 + iVar11;
        *(int *)(lVar7 + 8 + lVar6 * 0x18) = iVar9;
LAB_1400aec80:
        *(int *)(lVar7 + 0xc + lVar6 * 0x18) = iVar11 + iVar13;
        *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        if (iVar4 < *(int *)((longlong)plVar2 + 0x9c)) {
          *(int *)(plVar2 + 0x13) = iVar4 + 1;
          lVar7 = plVar2[0x12];
          *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x35;
          *(int *)(lVar7 + 4 + lVar6 * 0x18) = param_6 + iVar11;
          *(int *)(lVar7 + 8 + lVar6 * 0x18) = param_4;
          goto LAB_1400aec80;
        }
        uVar8 = 0x35;
        iVar4 = param_4;
LAB_1400aecdc:
        FUN_1400535b0((longlong)plVar2,uVar8,param_6 + iVar11,iVar4,iVar11 + iVar13);
      }
      if (*(char *)(*plVar2 + 99) == '\0') {
        lVar6 = plVar2[0x12] + (longlong)(int)plVar2[0x13] * 0x18;
        if (*(char *)(plVar2[0x12] + -0x17 + (longlong)(int)plVar2[0x13] * 0x18) == '\0') {
          if (plVar5 != (longlong *)0x0) {
            *(longlong **)(lVar6 + -8) = plVar5;
            *(undefined1 *)(lVar6 + -0x17) = 0xfe;
          }
        }
        else {
          FUN_1400537b0(plVar2,lVar6 + -0x18,plVar5,0xfffffffe);
        }
      }
      iVar4 = (int)plVar2[0x13];
      if (0 < (longlong)iVar4) {
        *(undefined2 *)(plVar2[0x12] + -0x16 + (longlong)iVar4 * 0x18) = 0x80;
      }
      uVar12 = uVar12 + 1;
      puVar10 = puVar10 + 8;
    } while (uVar1 != uVar12);
    if (*(int *)((longlong)plVar2 + 0x9c) <= iVar4) {
LAB_1400aedd9:
      FUN_1400535b0((longlong)plVar2,0x4e,param_6,iVar13,uVar1 - 1);
      return iVar13;
    }
  }
  *(int *)(plVar2 + 0x13) = iVar4 + 1;
  lVar6 = plVar2[0x12];
  lVar7 = (longlong)iVar4;
  *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0x4e;
  *(int *)(lVar6 + 4 + lVar7 * 0x18) = param_6;
  *(int *)(lVar6 + 8 + lVar7 * 0x18) = iVar13;
  *(uint *)(lVar6 + 0xc + lVar7 * 0x18) = uVar1 - 1;
  *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
  return iVar13;
}

