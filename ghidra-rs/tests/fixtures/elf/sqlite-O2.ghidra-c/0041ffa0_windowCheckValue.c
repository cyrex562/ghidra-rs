
void windowCheckValue(long *param_1,undefined4 param_2,int param_3)

{
  char cVar1;
  long lVar2;
  undefined *puVar3;
  byte bVar4;
  int iVar5;
  long lVar6;
  long *plVar7;
  long *plVar8;
  int iVar9;
  int iVar10;
  
  plVar8 = (long *)param_1[2];
  if (plVar8 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar8 = (long *)sqlite3VdbeCreate(param_1);
    cVar1 = *(char *)((long)param_1 + 0x1f);
    if (cVar1 == '\0') goto LAB_004201e1;
LAB_0041ffd0:
    *(byte *)((long)param_1 + 0x1f) = cVar1 - 1U;
    iVar9 = *(int *)((long)param_1 + (ulong)(byte)(cVar1 - 1U) * 4 + 200);
  }
  else {
    cVar1 = *(char *)((long)param_1 + 0x1f);
    if (cVar1 != '\0') goto LAB_0041ffd0;
LAB_004201e1:
    iVar9 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar9;
  }
  sqlite3VdbeAddOp3(plVar8,0x46,0,iVar9,0);
  iVar5 = (int)plVar8[0x13];
  if (param_3 < 3) {
    sqlite3VdbeAddOp3(plVar8,0xf,param_2,iVar5 + 2,0);
    iVar5 = (int)plVar8[0x13];
    goto LAB_004200ba;
  }
  if (*(char *)((long)param_1 + 0x1f) == '\0') {
    iVar10 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar10;
    if (*(int *)((long)plVar8 + 0x9c) <= iVar5) goto LAB_0042019f;
LAB_0042002f:
    *(int *)(plVar8 + 0x13) = iVar5 + 1;
    lVar6 = (long)iVar5;
    lVar2 = plVar8[0x12];
    *(int *)(lVar2 + 8 + lVar6 * 0x18) = iVar10;
    *(undefined4 *)(lVar2 + 0xc + lVar6 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar6 * 0x18) = 0;
    *(undefined8 *)(lVar2 + lVar6 * 0x18) = 0x74;
  }
  else {
    bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
    *(byte *)((long)param_1 + 0x1f) = bVar4;
    iVar10 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
    if (iVar5 < *(int *)((long)plVar8 + 0x9c)) goto LAB_0042002f;
LAB_0042019f:
    iVar5 = growOp3(plVar8,0x74,0,iVar10,0);
  }
  sqlite3VdbeChangeP4(plVar8,iVar5,"",0xffffffff);
  sqlite3VdbeAddOp3(plVar8,0x39,iVar10,(int)plVar8[0x13] + 2,param_2);
  iVar5 = (int)plVar8[0x13];
  if (0 < iVar5) {
    *(undefined2 *)(plVar8[0x12] + ((long)iVar5 * 3 + -3) * 8 + 2) = 0x53;
  }
LAB_004200ba:
  sqlite3VdbeAddOp3(plVar8,*(undefined4 *)(aOp_54 + (long)param_3 * 4),iVar9,iVar5 + 2,param_2);
  if (0 < (int)plVar8[0x13]) {
    *(undefined2 *)(plVar8[0x12] + ((long)(int)plVar8[0x13] * 3 + -3) * 8 + 2) = 0x43;
  }
  plVar7 = (long *)param_1[0x14];
  if ((long *)param_1[0x14] == (long *)0x0) {
    plVar7 = param_1;
  }
  *(undefined1 *)((long)plVar7 + 0x21) = 1;
  sqlite3VdbeAddOp3(plVar8,0x45,1,2,0);
  if (*(char *)(*plVar8 + 99) == '\0') {
    puVar3 = (&azErr_53)[param_3];
    lVar2 = (long)(int)plVar8[0x13] * 3 + -3;
    lVar6 = plVar8[0x12];
    *(undefined1 *)(lVar6 + 1 + lVar2 * 8) = 0xff;
    *(undefined **)(lVar6 + 0x10 + lVar2 * 8) = puVar3;
  }
  if (iVar9 != 0) {
    bVar4 = *(byte *)((long)param_1 + 0x1f);
    if (bVar4 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
      *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar9;
    }
  }
  return;
}

