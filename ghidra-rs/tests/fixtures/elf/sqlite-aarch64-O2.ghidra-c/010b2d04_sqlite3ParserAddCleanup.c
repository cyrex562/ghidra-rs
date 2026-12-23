
long sqlite3ParserAddCleanup(long *param_1,code *param_2,long param_3)

{
  long *plVar1;
  long lVar2;
  
  if (*param_1 == 0) {
    plVar1 = (long *)sqlite3Malloc(0x18);
  }
  else {
    plVar1 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
  }
  if (plVar1 == (long *)0x0) {
    (*param_2)(*param_1,param_3);
    param_3 = 0;
  }
  else {
    lVar2 = param_1[0x30];
    param_1[0x30] = (long)plVar1;
    plVar1[2] = (long)param_2;
    *plVar1 = lVar2;
    plVar1[1] = param_3;
  }
  return param_3;
}

