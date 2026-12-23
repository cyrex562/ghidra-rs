
void analyzeTable(long *param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined8 *puVar1;
  undefined *puVar2;
  int iVar3;
  uint uVar4;
  undefined8 uVar5;
  long *plVar6;
  undefined4 *puVar7;
  long lVar8;
  uint uVar9;
  
  if (param_2[0xc] == 0) {
    uVar9 = 0xffff8000;
  }
  else {
    uVar9 = 0xffffffff;
    plVar6 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar8 = *plVar6;
      uVar9 = uVar9 + 1;
      plVar6 = plVar6 + 4;
    } while (lVar8 != param_2[0xc]);
  }
  uVar4 = 1 << (ulong)(uVar9 & 0x1f);
  plVar6 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar6 = (long *)param_1[0x14];
  }
  if (((*(uint *)((long)plVar6 + 0x74) & uVar4) == 0) &&
     (*(uint *)((long)plVar6 + 0x74) = *(uint *)((long)plVar6 + 0x74) | uVar4, uVar9 == 1)) {
    sqlite3OpenTempDatabase(plVar6);
  }
  iVar3 = *(int *)((long)param_1 + 0x34);
  puVar1 = param_2;
  if (param_3 != (undefined8 *)0x0) {
    puVar1 = param_3;
  }
  uVar5 = *puVar1;
  *(uint *)(plVar6 + 0xe) = *(uint *)(plVar6 + 0xe) | uVar4;
  puVar2 = &DAT_01003012;
  if (param_3 != (undefined8 *)0x0) {
    puVar2 = &DAT_010010b8;
  }
  *(int *)((long)param_1 + 0x34) = iVar3 + 3;
  openStatTable(param_1,uVar9,iVar3,uVar5,puVar2);
  analyzeOneTable(param_1,param_2,param_3,iVar3,(int)param_1[7] + 1,
                  *(undefined4 *)((long)param_1 + 0x34));
  lVar8 = param_1[2];
  if (lVar8 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar8 = sqlite3VdbeCreate(param_1);
    if (lVar8 == 0) {
      return;
    }
  }
  iVar3 = *(int *)(lVar8 + 0x98);
  if (iVar3 < *(int *)(lVar8 + 0x9c)) {
    puVar7 = (undefined4 *)(*(long *)(lVar8 + 0x90) + (long)iVar3 * 0x18);
    *(int *)(lVar8 + 0x98) = iVar3 + 1;
    *puVar7 = 0x94;
    puVar7[1] = uVar9;
    *(undefined8 *)(puVar7 + 2) = 0;
    *(undefined8 *)(puVar7 + 4) = 0;
    return;
  }
  growOp3(lVar8,0x94,uVar9,0,0);
  return;
}

