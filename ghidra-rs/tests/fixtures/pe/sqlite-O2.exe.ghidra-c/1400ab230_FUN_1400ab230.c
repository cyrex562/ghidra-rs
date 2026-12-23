
void FUN_1400ab230(longlong *param_1,undefined4 param_2,uint param_3)

{
  undefined8 *puVar1;
  int iVar2;
  undefined4 uVar3;
  longlong lVar4;
  byte bVar5;
  longlong *plVar6;
  longlong lVar7;
  longlong *plVar8;
  int iVar9;
  int iVar10;
  
  plVar6 = (longlong *)param_1[2];
  if (plVar6 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar6 = FUN_1400119b0(param_1);
  }
  if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
    iVar9 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar9;
  }
  else {
    bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
    *(byte *)((longlong)param_1 + 0x1f) = bVar5;
    iVar9 = *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
  }
  iVar10 = (int)plVar6[0x13];
  lVar7 = (longlong)iVar10;
  if (iVar10 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar10 + 1;
    lVar4 = plVar6[0x12];
    *(undefined8 *)(lVar4 + lVar7 * 0x18) = 0x46;
    *(int *)(lVar4 + 8 + lVar7 * 0x18) = iVar9;
    *(undefined4 *)(lVar4 + 0xc + lVar7 * 0x18) = 0;
    *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x46,0,iVar9,0);
  }
  if (param_3 < 3) {
    iVar10 = (int)plVar6[0x13];
    lVar7 = (longlong)iVar10;
    if (iVar10 < *(int *)((longlong)plVar6 + 0x9c)) {
      *(int *)(plVar6 + 0x13) = iVar10 + 1;
      lVar4 = plVar6[0x12];
      *(undefined4 *)(lVar4 + lVar7 * 0x18) = 0xf;
      *(undefined4 *)(lVar4 + 4 + lVar7 * 0x18) = param_2;
      *(int *)(lVar4 + 8 + lVar7 * 0x18) = iVar10 + 2;
      *(undefined4 *)(lVar4 + 0xc + lVar7 * 0x18) = 0;
      *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar6,0xf,param_2,iVar10 + 2,0);
    }
  }
  else {
    if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
      iVar10 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar10;
    }
    else {
      bVar5 = *(char *)((longlong)param_1 + 0x1f) - 1;
      *(byte *)((longlong)param_1 + 0x1f) = bVar5;
      iVar10 = *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200);
    }
    FUN_140073cc0(plVar6,0x74,0,iVar10,0,(longlong *)&DAT_1400fd294,0xffffffff);
    iVar2 = (int)plVar6[0x13];
    lVar7 = (longlong)iVar2;
    if (iVar2 < *(int *)((longlong)plVar6 + 0x9c)) {
      *(int *)(plVar6 + 0x13) = iVar2 + 1;
      lVar4 = plVar6[0x12];
      *(undefined4 *)(lVar4 + lVar7 * 0x18) = 0x39;
      *(int *)(lVar4 + 4 + lVar7 * 0x18) = iVar10;
      *(int *)(lVar4 + 8 + lVar7 * 0x18) = iVar2 + 2;
      *(undefined4 *)(lVar4 + 0xc + lVar7 * 0x18) = param_2;
      *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar6,0x39,iVar10,iVar2 + 2,param_2);
    }
    if (0 < (longlong)(int)plVar6[0x13]) {
      *(undefined2 *)(plVar6[0x12] + -0x16 + (longlong)(int)plVar6[0x13] * 0x18) = 0x53;
    }
  }
  uVar3 = *(undefined4 *)(&DAT_140105e70 + (ulonglong)param_3 * 4);
  iVar10 = (int)plVar6[0x13];
  lVar7 = (longlong)iVar10;
  if (iVar10 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar10 + 1;
    lVar4 = plVar6[0x12];
    *(char *)(lVar4 + lVar7 * 0x18) = (char)uVar3;
    *(undefined2 *)(lVar4 + 2 + lVar7 * 0x18) = 0;
    *(int *)(lVar4 + 4 + lVar7 * 0x18) = iVar9;
    *(int *)(lVar4 + 8 + lVar7 * 0x18) = iVar10 + 2;
    *(undefined4 *)(lVar4 + 0xc + lVar7 * 0x18) = param_2;
    *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
    *(undefined1 *)(lVar4 + 1 + lVar7 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,(char)uVar3,iVar9,iVar10 + 2,param_2);
  }
  iVar10 = (int)plVar6[0x13];
  lVar7 = (longlong)iVar10;
  if (0 < lVar7) {
    *(undefined2 *)(plVar6[0x12] + -0x16 + lVar7 * 0x18) = 0x43;
  }
  plVar8 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar8 = param_1;
  }
  *(undefined1 *)((longlong)plVar8 + 0x21) = 1;
  if (iVar10 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar10 + 1;
    lVar4 = plVar6[0x12];
    puVar1 = (undefined8 *)(lVar4 + lVar7 * 0x18);
    *puVar1 = 0x100000045;
    puVar1[1] = 2;
    *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x45,1,2,0);
  }
  if (*(char *)(*plVar6 + 99) == '\0') {
    iVar10 = *(int *)(&DAT_140105d50 + (ulonglong)param_3 * 4);
    lVar7 = plVar6[0x12];
    lVar4 = plVar6[0x13];
    *(undefined1 *)(lVar7 + -0x17 + (longlong)(int)lVar4 * 0x18) = 0xff;
    *(undefined **)(lVar7 + -8 + (longlong)(int)lVar4 * 0x18) = &DAT_140105d50 + iVar10;
  }
  if (iVar9 != 0) {
    bVar5 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar5 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar5 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar5 * 4 + 200) = iVar9;
    }
  }
  return;
}

