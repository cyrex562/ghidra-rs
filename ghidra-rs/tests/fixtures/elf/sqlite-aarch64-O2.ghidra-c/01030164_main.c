
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 main(uint param_1,undefined8 *param_2)

{
  FILE *param0;
  int iVar1;
  undefined8 uVar2;
  char *param2;
  long lVar3;
  char *local_38;
  undefined8 local_18;
  
  local_18 = 0;
  iVar1 = sqlite3_open(":memory:",&local_18);
  param0 = _stderr;
  if (iVar1 == 0) {
    if (1 < (int)param_1) {
      lVar3 = (ulong)param_1 - 1;
      do {
        param_2 = param_2 + 1;
        local_38 = (char *)0x0;
        iVar1 = sqlite3_exec(local_18,*param_2,print_row,0,&local_38);
        if (iVar1 != 0) {
          fprintf(_stderr,"error: %s\n",local_38);
          sqlite3_free(local_38);
          sqlite3_close(local_18);
          return 1;
        }
        lVar3 = lVar3 + -1;
      } while (lVar3 != 0);
    }
    sqlite3_close(local_18);
    uVar2 = 0;
  }
  else {
    param2 = (char *)sqlite3_errmsg(local_18);
    fprintf(param0,"open: %s\n",param2);
    uVar2 = 1;
  }
  return uVar2;
}

