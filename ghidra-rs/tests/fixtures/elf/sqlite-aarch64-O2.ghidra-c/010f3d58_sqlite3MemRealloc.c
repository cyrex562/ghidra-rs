
long * sqlite3MemRealloc(long param_1,int param_2)

{
  long *plVar1;
  long *plVar2;
  
  plVar1 = realloc((undefined4 *)(param_1 + -8),(long)(param_2 + 8));
  if (plVar1 == (long *)0x0) {
    sqlite3_log(7,"failed memory resize %u to %u bytes",*(undefined4 *)(param_1 + -8),param_2);
    plVar2 = (long *)0x0;
  }
  else {
    plVar2 = plVar1 + 1;
    *plVar1 = (long)param_2;
  }
  return plVar2;
}

