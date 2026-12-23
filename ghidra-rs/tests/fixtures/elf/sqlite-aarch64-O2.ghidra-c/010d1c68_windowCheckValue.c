
void windowCheckValue(long *param_1,undefined4 param_2,uint param_3)

{
  long *plVar1;
  int iVar2;
  uint uVar3;
  undefined4 uVar4;
  char cVar5;
  byte bVar6;
  long lVar7;
  undefined8 *puVar8;
  undefined4 *puVar9;
  undefined1 *puVar10;
  int iVar11;
  long *plVar12;
  int iVar13;
  
  plVar12 = (long *)param_1[2];
  if (plVar12 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar12 = (long *)sqlite3VdbeCreate(param_1);
    cVar5 = *(char *)((long)param_1 + 0x1f);
  }
  else {
    cVar5 = *(char *)((long)param_1 + 0x1f);
  }
  if (cVar5 == '\0') {
    iVar11 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar11;
  }
  else {
    *(byte *)((long)param_1 + 0x1f) = cVar5 - 1U;
    iVar11 = *(int *)((long)param_1 + (ulong)(byte)(cVar5 - 1U) * 4 + 200);
  }
  iVar13 = (int)plVar12[0x13];
  if (iVar13 < *(int *)((long)plVar12 + 0x9c)) {
    puVar8 = (undefined8 *)(plVar12[0x12] + (long)iVar13 * 0x18);
    *(int *)(plVar12 + 0x13) = iVar13 + 1;
    *puVar8 = 0x46;
    *(int *)(puVar8 + 1) = iVar11;
    *(undefined4 *)((long)puVar8 + 0xc) = 0;
    puVar8[2] = 0;
  }
  else {
    growOp3(plVar12,0x46,0,iVar11,0);
  }
  if (param_3 < 3) {
    iVar13 = (int)plVar12[0x13];
    if (iVar13 < *(int *)((long)plVar12 + 0x9c)) {
      puVar9 = (undefined4 *)(plVar12[0x12] + (long)iVar13 * 0x18);
      *(int *)(plVar12 + 0x13) = iVar13 + 1;
      *puVar9 = 0xf;
      puVar9[1] = param_2;
      puVar9[2] = iVar13 + 2;
      puVar9[3] = 0;
      *(undefined8 *)(puVar9 + 4) = 0;
    }
    else {
      growOp3(plVar12,0xf,param_2,iVar13 + 2,0);
    }
  }
  else {
    if (*(char *)((long)param_1 + 0x1f) == '\0') {
      iVar13 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar13;
    }
    else {
      bVar6 = *(char *)((long)param_1 + 0x1f) - 1;
      *(byte *)((long)param_1 + 0x1f) = bVar6;
      iVar13 = *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200);
    }
    sqlite3VdbeAddOp4(plVar12,0x74,0,iVar13,0,"",0xffffffff);
    iVar2 = (int)plVar12[0x13];
    if (iVar2 < *(int *)((long)plVar12 + 0x9c)) {
      puVar9 = (undefined4 *)(plVar12[0x12] + (long)iVar2 * 0x18);
      *(int *)(plVar12 + 0x13) = iVar2 + 1;
      *puVar9 = 0x39;
      puVar9[1] = iVar13;
      puVar9[2] = iVar2 + 2;
      puVar9[3] = param_2;
      *(undefined8 *)(puVar9 + 4) = 0;
    }
    else {
      growOp3(plVar12,0x39,iVar13,iVar2 + 2,param_2);
    }
    if (0 < (int)*(uint *)(plVar12 + 0x13)) {
      *(undefined2 *)(plVar12[0x12] + (ulong)*(uint *)(plVar12 + 0x13) * 0x18 + -0x16) = 0x53;
    }
  }
  iVar13 = (int)plVar12[0x13];
  uVar4 = *(undefined4 *)(windowCheckValue_aOp + (ulong)param_3 * 4);
  if (iVar13 < *(int *)((long)plVar12 + 0x9c)) {
    puVar10 = (undefined1 *)(plVar12[0x12] + (long)iVar13 * 0x18);
    *(int *)(plVar12 + 0x13) = iVar13 + 1;
    *puVar10 = (char)uVar4;
    *(undefined2 *)(puVar10 + 2) = 0;
    *(int *)(puVar10 + 4) = iVar11;
    *(int *)(puVar10 + 8) = iVar13 + 2;
    *(undefined4 *)(puVar10 + 0xc) = param_2;
    *(undefined8 *)(puVar10 + 0x10) = 0;
    puVar10[1] = 0;
  }
  else {
    growOp3(plVar12,uVar4,iVar11,iVar13 + 2,param_2);
  }
  uVar3 = *(uint *)(plVar12 + 0x13);
  if (0 < (int)uVar3) {
    *(undefined2 *)(plVar12[0x12] + (ulong)uVar3 * 0x18 + -0x16) = 0x43;
  }
  iVar13 = *(int *)((long)plVar12 + 0x9c);
  plVar1 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar1 = (long *)param_1[0x14];
  }
  *(undefined1 *)((long)plVar1 + 0x21) = 1;
  if ((int)uVar3 < iVar13) {
    puVar9 = (undefined4 *)(plVar12[0x12] + (long)(int)uVar3 * 0x18);
    *(uint *)(plVar12 + 0x13) = uVar3 + 1;
    *puVar9 = 0x45;
    *(undefined8 *)(puVar9 + 1) = 0x200000001;
    puVar9[3] = 0;
    *(undefined8 *)(puVar9 + 4) = 0;
  }
  else {
    growOp3(plVar12,0x45,1,2,0);
  }
  if (*(char *)(*plVar12 + 99) == '\0') {
    lVar7 = plVar12[0x12] + (long)(int)plVar12[0x13] * 0x18;
    iVar13 = *(int *)(windowCheckValue_azErr_rel + (ulong)param_3 * 4);
    *(undefined1 *)(lVar7 + -0x17) = 0xff;
    *(undefined1 **)(lVar7 + -8) = windowCheckValue_azErr_rel + iVar13;
  }
  if (iVar11 != 0) {
    bVar6 = *(byte *)((long)param_1 + 0x1f);
    if (bVar6 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
      *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = iVar11;
    }
  }
  return;
}

