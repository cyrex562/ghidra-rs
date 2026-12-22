
ulong sqlite3TwoPartName(long *param_1,undefined8 *param_2,long param_3,long *param_4)

{
  long lVar1;
  long lVar2;
  ulong uVar3;
  
  lVar1 = *param_1;
  if (*(int *)(param_3 + 8) == 0) {
    uVar3 = (ulong)*(byte *)(lVar1 + 0xc4);
    *param_4 = (long)param_2;
  }
  else {
    if (*(char *)(lVar1 + 0xc5) == '\0') {
      *param_4 = param_3;
      if (param_2 == (undefined8 *)0x0) {
        uVar3 = sqlite3FindDbName(lVar1,0);
      }
      else {
        lVar2 = sqlite3DbStrNDup(lVar1,*param_2,*(undefined4 *)(param_2 + 1));
        sqlite3Dequote(lVar2);
        uVar3 = sqlite3FindDbName(lVar1,lVar2);
        if (lVar2 != 0) {
          sqlite3DbFreeNN(lVar1,lVar2);
          uVar3 = uVar3 & 0xffffffff;
        }
      }
      if (-1 < (int)uVar3) {
        return uVar3;
      }
      sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
    }
    else {
      sqlite3ErrorMsg(param_1,"corrupt database");
    }
    uVar3 = 0xffffffff;
  }
  return uVar3;
}

