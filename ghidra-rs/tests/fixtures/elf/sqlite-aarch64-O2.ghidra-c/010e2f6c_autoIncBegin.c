
int autoIncBegin(long *param_1,int param_2,long param_3)

{
  int iVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  long *plVar5;
  
  if ((*(byte *)(param_3 + 0x30) >> 3 & 1) == 0) {
    return 0;
  }
  lVar3 = *param_1;
  if ((*(byte *)(lVar3 + 0x2c) >> 2 & 1) == 0) {
    plVar2 = param_1;
    if ((long *)param_1[0x14] != (long *)0x0) {
      plVar2 = (long *)param_1[0x14];
    }
    lVar4 = *(long *)(*(long *)(*(long *)(lVar3 + 0x20) + (long)param_2 * 0x20 + 0x18) + 0x68);
    if ((((lVar4 == 0) || (*(char *)(lVar4 + 0x30) < '\0')) || (*(char *)(lVar4 + 0x3f) == '\x01'))
       || (*(short *)(lVar4 + 0x36) != 2)) {
      *(undefined4 *)(param_1 + 3) = 0x20b;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    }
    else {
      plVar5 = plVar2 + 0x13;
      while (plVar5 = (long *)*plVar5, plVar5 != (long *)0x0) {
        if (plVar5[1] == param_3) {
          return *(int *)((long)plVar5 + 0x14);
        }
      }
      plVar5 = (long *)sqlite3DbMallocRawNN(lVar3,0x18);
      sqlite3ParserAddCleanup(plVar2,sqlite3DbFree,plVar5);
      if (*(char *)(*param_1 + 99) == '\0') {
        lVar4 = plVar2[0x13];
        lVar3 = plVar2[7];
        plVar2[0x13] = (long)plVar5;
        *plVar5 = lVar4;
        plVar5[1] = param_3;
        iVar1 = (int)lVar3 + 2;
        *(int *)(plVar5 + 2) = param_2;
        *(int *)((long)plVar5 + 0x14) = iVar1;
        *(int *)(plVar2 + 7) = (int)lVar3 + 4;
        return iVar1;
      }
    }
  }
  return 0;
}

