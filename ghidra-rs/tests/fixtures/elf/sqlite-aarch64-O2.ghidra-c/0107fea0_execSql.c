
ulong execSql(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  uint uVar1;
  uint uVar2;
  ulong uVar3;
  char *pcVar4;
  undefined8 uVar5;
  undefined8 local_38;
  
  uVar3 = sqlite3LockAndPrepare(param_1,param_3,0xffffffff,0x80,0,&local_38,0);
  if ((int)uVar3 == 0) {
LAB_0107fef4:
    do {
      do {
        uVar2 = sqlite3_step(local_38);
        if (uVar2 != 100) goto LAB_0107ff64;
        pcVar4 = (char *)sqlite3_column_text(local_38,0);
      } while (pcVar4 == (char *)0x0);
      if (*pcVar4 == 'I') {
        if ((pcVar4[1] != 'N') || (pcVar4[2] != 'S')) goto LAB_0107fef4;
      }
      else if ((*pcVar4 != 'C') || ((pcVar4[1] != 'R' || (pcVar4[2] != 'E')))) goto LAB_0107fef4;
      uVar2 = execSql(param_1,param_2);
    } while (uVar2 == 0);
LAB_0107ff64:
    uVar1 = 0;
    if (uVar2 != 0x65) {
      uVar1 = uVar2;
    }
    if (uVar1 != 0) {
      uVar5 = sqlite3_errmsg(param_1);
      sqlite3SetString(param_2,param_1,uVar5);
    }
    sqlite3_finalize(local_38);
    uVar3 = (ulong)uVar1;
  }
  return uVar3;
}

