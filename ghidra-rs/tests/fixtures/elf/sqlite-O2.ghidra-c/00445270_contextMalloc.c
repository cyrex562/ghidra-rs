
long contextMalloc(long *param_1,long param_2)

{
  long lVar1;
  
  if (*(int *)(*(long *)(*param_1 + 0x28) + 0x88) < param_2) {
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    sqlite3VdbeMemSetStr(*param_1,"string or blob too big",0xffffffffffffffff,1,0);
    return 0;
  }
  lVar1 = sqlite3Malloc(param_2);
  if (lVar1 == 0) {
    sqlite3_result_error_nomem(param_1);
  }
  return lVar1;
}

