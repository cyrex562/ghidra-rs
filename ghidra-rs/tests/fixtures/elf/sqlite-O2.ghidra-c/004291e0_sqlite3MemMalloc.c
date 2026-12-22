
long * sqlite3MemMalloc(int param_1)

{
  long *plVar1;
  
  plVar1 = malloc((long)(param_1 + 8));
  if (plVar1 == (long *)0x0) {
    sqlite3_log(7,"failed to allocate %u bytes of memory",param_1);
    plVar1 = (long *)0x0;
  }
  else {
    *plVar1 = (long)param_1;
    plVar1 = plVar1 + 1;
  }
  return plVar1;
}

