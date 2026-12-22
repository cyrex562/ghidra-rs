
undefined1 (*) [16]
sqlite3_backup_init(long param_1,undefined8 param_2,long param_3,undefined8 param_4)

{
  int *piVar1;
  long lVar2;
  undefined1 (*pauVar3) [16];
  undefined8 uVar4;
  long lVar5;
  
  if (param_3 == param_1) {
    sqlite3ErrorWithMsg(param_3,1,"source and destination must be distinct");
  }
  else {
    pauVar3 = (undefined1 (*) [16])sqlite3Malloc(0x48);
    if (pauVar3 == (undefined1 (*) [16])0x0) {
      *(undefined4 *)(param_1 + 0x50) = 7;
      sqlite3ErrorFinish(param_1,7);
    }
    else {
      *(undefined8 *)pauVar3[4] = 0;
      *pauVar3 = (undefined1  [16])0x0;
      pauVar3[1] = (undefined1  [16])0x0;
      pauVar3[2] = (undefined1  [16])0x0;
      pauVar3[3] = (undefined1  [16])0x0;
      uVar4 = findBtree(param_1,param_3,param_4);
      *(undefined8 *)(pauVar3[2] + 8) = uVar4;
      lVar5 = findBtree(param_1,param_1,param_2);
      lVar2 = *(long *)(pauVar3[2] + 8);
      *(long *)*pauVar3 = param_1;
      *(long *)(*pauVar3 + 8) = lVar5;
      *(long *)pauVar3[2] = param_3;
      *(undefined4 *)(pauVar3[1] + 8) = 1;
      *(undefined4 *)(pauVar3[3] + 0xc) = 0;
      if ((lVar2 != 0) && (lVar5 != 0)) {
        if (*(char *)(lVar5 + 0x10) == '\0') {
          piVar1 = (int *)(lVar2 + 0x18);
          *piVar1 = *piVar1 + 1;
          return pauVar3;
        }
        sqlite3ErrorWithMsg(param_1,1,"destination database is in use");
      }
      sqlite3_free(pauVar3);
    }
  }
  return (undefined1 (*) [16])0x0;
}

