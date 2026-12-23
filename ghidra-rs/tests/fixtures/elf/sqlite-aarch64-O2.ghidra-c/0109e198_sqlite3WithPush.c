
void sqlite3WithPush(long *param_1,long param_2,char param_3)

{
  long *plVar1;
  long lVar2;
  
  if (param_2 != 0) {
    if (param_3 != '\0') {
      if (*param_1 == 0) {
        plVar1 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar1 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
      }
      if (plVar1 == (long *)0x0) {
        sqlite3WithDelete(*param_1);
        return;
      }
      lVar2 = param_1[0x30];
      param_1[0x30] = (long)plVar1;
      *plVar1 = lVar2;
      plVar1[1] = param_2;
      plVar1[2] = (long)sqlite3WithDelete;
    }
    if ((int)param_1[6] == 0) {
      lVar2 = param_1[0x2f];
      param_1[0x2f] = param_2;
      *(long *)(param_2 + 8) = lVar2;
    }
  }
  return;
}

