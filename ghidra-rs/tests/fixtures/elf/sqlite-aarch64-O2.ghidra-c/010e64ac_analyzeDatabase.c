
void analyzeDatabase(long *param_1,uint param_2)

{
  undefined4 uVar1;
  int iVar2;
  uint uVar3;
  undefined4 *puVar4;
  long lVar5;
  long *plVar6;
  
  uVar3 = 1 << (ulong)(param_2 & 0x1f);
  plVar6 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar6 = (long *)param_1[0x14];
  }
  lVar5 = *(long *)(*(long *)(*param_1 + 0x20) + (long)(int)param_2 * 0x20 + 0x18);
  if (((*(uint *)((long)plVar6 + 0x74) & uVar3) == 0) &&
     (*(uint *)((long)plVar6 + 0x74) = *(uint *)((long)plVar6 + 0x74) | uVar3, param_2 == 1)) {
    sqlite3OpenTempDatabase(plVar6);
  }
  iVar2 = *(int *)((long)param_1 + 0x34);
  *(uint *)(plVar6 + 0xe) = *(uint *)(plVar6 + 0xe) | uVar3;
  *(int *)((long)param_1 + 0x34) = iVar2 + 3;
  openStatTable(param_1,param_2,iVar2,0,0);
  plVar6 = *(long **)(lVar5 + 0x10);
  if (plVar6 != (long *)0x0) {
    uVar1 = *(undefined4 *)((long)param_1 + 0x34);
    lVar5 = param_1[7];
    do {
      analyzeOneTable(param_1,plVar6[2],0,iVar2,(int)lVar5 + 1,uVar1);
      plVar6 = (long *)*plVar6;
    } while (plVar6 != (long *)0x0);
  }
  lVar5 = param_1[2];
  if (lVar5 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar5 = sqlite3VdbeCreate(param_1);
    if (lVar5 == 0) {
      return;
    }
  }
  iVar2 = *(int *)(lVar5 + 0x98);
  if (iVar2 < *(int *)(lVar5 + 0x9c)) {
    puVar4 = (undefined4 *)(*(long *)(lVar5 + 0x90) + (long)iVar2 * 0x18);
    *(int *)(lVar5 + 0x98) = iVar2 + 1;
    *puVar4 = 0x94;
    puVar4[1] = param_2;
    *(undefined8 *)(puVar4 + 2) = 0;
    *(undefined8 *)(puVar4 + 4) = 0;
    return;
  }
  growOp3(lVar5,0x94,param_2,0,0);
  return;
}

