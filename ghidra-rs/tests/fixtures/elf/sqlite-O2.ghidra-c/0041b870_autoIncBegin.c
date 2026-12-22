
int autoIncBegin(long *param_1,int param_2,long param_3)

{
  long lVar1;
  long lVar2;
  undefined8 *puVar3;
  int iVar4;
  long *plVar5;
  long *plVar6;
  long *plVar7;
  
  if (((*(byte *)(param_3 + 0x30) & 8) == 0) ||
     (lVar1 = *param_1, (*(byte *)(lVar1 + 0x2c) & 4) != 0)) {
    return 0;
  }
  plVar7 = (long *)param_1[0x14];
  if ((long *)param_1[0x14] == (long *)0x0) {
    plVar7 = param_1;
  }
  lVar2 = *(long *)(*(long *)((long)param_2 * 0x20 + *(long *)(lVar1 + 0x20) + 0x18) + 0x68);
  if ((((lVar2 == 0) || ((*(byte *)(lVar2 + 0x30) & 0x80) != 0)) ||
      (*(char *)(lVar2 + 0x3f) == '\x01')) || (*(short *)(lVar2 + 0x36) != 2)) {
    *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    *(undefined4 *)(param_1 + 3) = 0x20b;
    return 0;
  }
  puVar3 = (undefined8 *)plVar7[0x13];
  while( true ) {
    if (puVar3 == (undefined8 *)0x0) {
      plVar5 = (long *)sqlite3DbMallocRawNN(lVar1,0x18);
      if (*plVar7 == 0) {
        plVar6 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar6 = (long *)sqlite3DbMallocRawNN(*plVar7,0x18);
      }
      if (plVar6 == (long *)0x0) {
        sqlite3DbFree(*plVar7,plVar5);
      }
      else {
        *plVar6 = plVar7[0x30];
        plVar7[0x30] = (long)plVar6;
        plVar6[1] = (long)plVar5;
        plVar6[2] = (long)sqlite3DbFree;
      }
      if (*(char *)(*param_1 + 99) == '\0') {
        lVar1 = plVar7[7];
        *plVar5 = plVar7[0x13];
        iVar4 = (int)lVar1 + 2;
        plVar7[0x13] = (long)plVar5;
        plVar5[1] = param_3;
        *(int *)(plVar5 + 2) = param_2;
        *(int *)((long)plVar5 + 0x14) = iVar4;
        *(int *)(plVar7 + 7) = (int)lVar1 + 4;
      }
      else {
        iVar4 = 0;
      }
      return iVar4;
    }
    if (puVar3[1] == param_3) break;
    puVar3 = (undefined8 *)*puVar3;
  }
  return *(int *)((long)puVar3 + 0x14);
}

