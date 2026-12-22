
long * sqlite3VtabCreateModule(long param_1,char *param_2,long param_3,long param_4,long param_5)

{
  long *plVar1;
  int *piVar2;
  long lVar3;
  size_t sVar4;
  long *plVar5;
  void *pvVar6;
  long *plVar7;
  uint uVar8;
  int iVar9;
  
  if (param_3 == 0) {
    plVar5 = (long *)0x0;
    plVar7 = (long *)sqlite3HashInsert(param_1 + 0x218,param_2,0);
    if (plVar7 == (long *)0x0) {
      return (long *)0x0;
    }
    lVar3 = plVar7[5];
  }
  else {
    if (param_2 == (char *)0x0) {
      iVar9 = 0x31;
      uVar8 = 0;
    }
    else {
      sVar4 = strlen(param_2);
      uVar8 = (uint)sVar4 & 0x3fffffff;
      iVar9 = uVar8 + 0x31;
    }
    plVar5 = (long *)sqlite3Malloc(iVar9);
    if (plVar5 == (long *)0x0) {
      sqlite3OomFault(param_1);
      return (long *)0x0;
    }
    pvVar6 = memcpy(plVar5 + 6,param_2,(long)(int)(uVar8 + 1));
    *plVar5 = param_3;
    plVar5[1] = (long)pvVar6;
    plVar5[3] = param_4;
    plVar5[4] = param_5;
    plVar5[5] = 0;
    *(undefined4 *)(plVar5 + 2) = 1;
    plVar7 = (long *)sqlite3HashInsert(param_1 + 0x218,pvVar6,plVar5);
    if (plVar7 == (long *)0x0) {
      return plVar5;
    }
    if (plVar5 == plVar7) {
      sqlite3OomFault(param_1,plVar5);
      sqlite3DbFreeNN();
      return (long *)0x0;
    }
    lVar3 = plVar7[5];
  }
  if (lVar3 == 0) goto LAB_0041bacd;
  *(uint *)(lVar3 + 0x30) = *(uint *)(lVar3 + 0x30) | 0x4000;
  if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
    piVar2 = (int *)(lVar3 + 0x2c);
    *piVar2 = *piVar2 + -1;
    if (*piVar2 == 0) goto LAB_0041babd;
  }
  else {
LAB_0041babd:
    deleteTable(param_1);
  }
  plVar7[5] = 0;
LAB_0041bacd:
  plVar1 = plVar7 + 2;
  *(int *)plVar1 = (int)*plVar1 + -1;
  if ((int)*plVar1 != 0) {
    return plVar5;
  }
  if ((code *)plVar7[4] != (code *)0x0) {
    (*(code *)plVar7[4])(plVar7[3]);
  }
  sqlite3DbFreeNN(param_1,plVar7);
  return plVar5;
}

