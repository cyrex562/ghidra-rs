
long * sqlite3VtabCreateModule(long param_1,c_char *param_2,long param_3,long param_4,long param_5)

{
  int iVar1;
  usize uVar2;
  long *plVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  uint uVar7;
  
  if (param_3 == 0) {
    plVar3 = (long *)0x0;
  }
  else {
    if (param_2 == (c_char *)0x0) {
      uVar7 = 0;
    }
    else {
      uVar2 = strlen(param_2);
      uVar7 = (uint)uVar2 & 0x3fffffff;
    }
    plVar3 = (long *)sqlite3Malloc(uVar7 + 0x31);
    if (plVar3 == (long *)0x0) {
      if ((*(char *)(param_1 + 99) != '\0') || (*(char *)(param_1 + 100) != '\0')) {
        return (long *)0x0;
      }
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xdc)) {
        *(undefined4 *)(param_1 + 400) = 1;
      }
      *(undefined2 *)(param_1 + 0x19c) = 0;
      *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
      if (*(long *)(param_1 + 0x158) == 0) {
        return (long *)0x0;
      }
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      return (long *)0x0;
    }
    memcpyFast((____u8)(plVar3 + 6),param_2,(ulong)(uVar7 + 1));
    param_2 = (c_char *)(plVar3 + 6);
    *plVar3 = param_3;
    plVar3[1] = (long)(plVar3 + 6);
    plVar3[3] = param_4;
    plVar3[4] = param_5;
    plVar3[5] = 0;
    *(undefined4 *)(plVar3 + 2) = 1;
  }
  plVar4 = (long *)sqlite3HashInsert(param_1 + 0x218,param_2,plVar3);
  if (plVar4 == (long *)0x0) {
    return plVar3;
  }
  if (plVar4 != plVar3) {
    lVar5 = plVar4[5];
    if (lVar5 != 0) {
      lVar6 = *(long *)(param_1 + 0x2f8);
      *(uint *)(lVar5 + 0x30) = *(uint *)(lVar5 + 0x30) | 0x4000;
      if ((lVar6 != 0) ||
         (iVar1 = *(int *)(lVar5 + 0x2c) + -1, *(int *)(lVar5 + 0x2c) = iVar1, iVar1 == 0)) {
        deleteTable(param_1);
      }
      plVar4[5] = 0;
    }
    sqlite3VtabModuleUnref(param_1,plVar4);
    return plVar3;
  }
  if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xdc)) {
      *(undefined4 *)(param_1 + 400) = 1;
    }
    *(undefined2 *)(param_1 + 0x19c) = 0;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    if (*(long *)(param_1 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
    }
  }
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,plVar4);
    return (long *)0x0;
  }
  if (plVar3 < *(long **)(param_1 + 0x1e8)) {
    if (*(long **)(param_1 + 0x1d8) <= plVar3) {
      lVar5 = *(long *)(param_1 + 0x1d0);
      *(long **)(param_1 + 0x1d0) = plVar4;
      *plVar4 = lVar5;
      return (long *)0x0;
    }
    if (*(long **)(param_1 + 0x1e0) <= plVar3) {
      lVar5 = *(long *)(param_1 + 0x1c0);
      *(long **)(param_1 + 0x1c0) = plVar4;
      *plVar4 = lVar5;
      return (long *)0x0;
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(plVar4);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar4);
  return (long *)0x0;
}

