
void sqlite3BtreeRollback(long *param_1,ulong param_2,undefined8 param_3)

{
  long *plVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  long local_28;
  
  plVar1 = (long *)param_1[1];
  plVar1[1] = *param_1;
  if ((int)param_2 == 0) {
    if ((plVar1[2] == 0) || (uVar3 = saveCursorsOnList(plVar1[2],0,0), uVar3 == 0))
    goto LAB_0103abf8;
    param_2 = (ulong)uVar3;
    param_3 = 0;
  }
  sqlite3BtreeTripAllCursors(param_1,param_2,param_3);
LAB_0103abf8:
  if ((char)param_1[2] == '\x02') {
    sqlite3PagerRollback(*plVar1);
    iVar2 = (**(code **)(*plVar1 + 0x108))(*plVar1,1,&local_28,0);
    if (iVar2 == 0) {
      lVar4 = *(long *)(local_28 + 0x10);
      if (*(int *)(lVar4 + 4) == 1) {
        lVar5 = *(long *)(lVar4 + 0x50);
      }
      else {
        lVar5 = *(long *)(local_28 + 8);
        *(long *)(lVar4 + 0x70) = local_28;
        *(undefined4 *)(lVar4 + 4) = 1;
        *(long **)(lVar4 + 0x48) = plVar1;
        *(long *)(lVar4 + 0x50) = lVar5;
        *(undefined1 *)(lVar4 + 9) = 100;
      }
      uVar3 = (*(uint *)(lVar5 + 0x1c) & 0xff00ff00) >> 8 |
              (*(uint *)(lVar5 + 0x1c) & 0xff00ff) << 8;
      uVar3 = uVar3 >> 0x10 | uVar3 << 0x10;
      if (uVar3 == 0) {
        uVar3 = *(uint *)(*plVar1 + 0x20);
      }
      *(uint *)(plVar1 + 8) = uVar3;
      releasePageOne();
    }
    *(undefined1 *)((long)plVar1 + 0x24) = 1;
    sqlite3BitvecDestroy(plVar1[0xc]);
    plVar1[0xc] = 0;
  }
  btreeEndTransaction(param_1);
  return;
}

