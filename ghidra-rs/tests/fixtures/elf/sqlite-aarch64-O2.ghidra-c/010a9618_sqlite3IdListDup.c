
long * sqlite3IdListDup(long param_1,long *param_2)

{
  undefined8 *puVar1;
  undefined4 uVar2;
  long lVar3;
  int iVar4;
  long *plVar5;
  long lVar6;
  usize uVar7;
  ____u8 dest;
  c_char *s;
  long lVar8;
  long lVar9;
  long lVar10;
  
  if (param_2 == (long *)0x0) {
    return (long *)0x0;
  }
  plVar5 = (long *)sqlite3DbMallocRawNN(param_1,0x10);
  if (plVar5 == (long *)0x0) {
    return (long *)0x0;
  }
  lVar6 = param_2[1];
  *(int *)(plVar5 + 1) = (int)lVar6;
  lVar6 = sqlite3DbMallocRawNN(param_1,(long)(int)lVar6 << 4);
  *plVar5 = lVar6;
  if (lVar6 != 0) {
    if ((int)param_2[1] < 1) {
      return plVar5;
    }
    lVar8 = 0;
    lVar6 = 0;
    do {
      lVar10 = *param_2;
      lVar9 = *plVar5;
      s = *(c_char **)(lVar10 + lVar8);
      if (s == (c_char *)0x0) {
        dest = (____u8)0x0;
      }
      else {
        uVar7 = strlen(s);
        if (param_1 == 0) {
          dest = (____u8)sqlite3Malloc(uVar7 + 1);
        }
        else {
          dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar7 + 1);
        }
        if (dest != (____u8)0x0) {
          memcpyFast(dest,s,uVar7 + 1);
        }
      }
      lVar3 = param_2[1];
      lVar6 = lVar6 + 1;
      uVar2 = *(undefined4 *)(lVar10 + lVar8 + 8);
      puVar1 = (undefined8 *)(lVar9 + lVar8);
      lVar8 = lVar8 + 0x10;
      *puVar1 = dest;
      *(undefined4 *)(puVar1 + 1) = uVar2;
    } while (lVar6 < (int)lVar3);
    return plVar5;
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,plVar5);
      return (long *)0x0;
    }
    if (plVar5 < *(long **)(param_1 + 0x1e8)) {
      if (plVar5 < *(long **)(param_1 + 0x1d8)) {
        if (plVar5 < *(long **)(param_1 + 0x1e0)) goto LAB_010a974c;
        lVar6 = *(long *)(param_1 + 0x1c0);
        *(long **)(param_1 + 0x1c0) = plVar5;
      }
      else {
        lVar6 = *(long *)(param_1 + 0x1d0);
        *(long **)(param_1 + 0x1d0) = plVar5;
      }
      *plVar5 = lVar6;
      return (long *)0x0;
    }
  }
LAB_010a974c:
  if (sqlite3Config != 0) {
    iVar4 = (*DAT_01118580)(plVar5);
    sqlite3Stat = sqlite3Stat - iVar4;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar5);
  return (long *)0x0;
}

