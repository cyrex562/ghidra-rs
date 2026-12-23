
long * sqlite3MemMalloc(int param_1)

{
  long *plVar1;
  long *plVar2;
  
  plVar1 = malloc((long)(param_1 + 8));
  if (plVar1 == (long *)0x0) {
    sqlite3_log(7,"failed to allocate %u bytes of memory",param_1);
    plVar2 = (long *)0x0;
  }
  else {
    plVar2 = plVar1 + 1;
    *plVar1 = (long)param_1;
  }
  return plVar2;
}

