
void sqlite3VdbeDelete(long *param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  
  lVar1 = *param_1;
  sqlite3VdbeClearObject(lVar1,param_1);
  lVar2 = param_1[1];
  lVar3 = param_1[2];
  if (lVar2 == 0) {
    *(long *)(lVar1 + 8) = lVar3;
  }
  else {
    *(long *)(lVar2 + 0x10) = lVar3;
  }
  if (lVar3 != 0) {
    *(long *)(lVar3 + 8) = lVar2;
  }
  *(undefined4 *)((long)param_1 + 0x24) = 0x5606c3c8;
  *param_1 = 0;
  sqlite3DbFreeNN(lVar1,param_1);
  return;
}

