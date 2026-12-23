
void notValidImpl(undefined8 param_1,long param_2,undefined8 param_3,undefined1 *param_4)

{
  uint uVar1;
  char *pcVar2;
  
  uVar1 = *(uint *)(param_2 + 0x28);
  if ((uVar1 >> 5 & 1) == 0) {
    if ((uVar1 >> 2 & 1) == 0) {
      pcVar2 = "partial index WHERE clauses";
      if ((uVar1 & 8) != 0) {
        pcVar2 = "generated columns";
      }
    }
    else {
      pcVar2 = "CHECK constraints";
    }
  }
  else {
    pcVar2 = "index expressions";
  }
  sqlite3ErrorMsg(param_1,"%s prohibited in %s",param_3,pcVar2);
  if (param_4 != (undefined1 *)0x0) {
    *param_4 = 0x78;
  }
  return;
}

