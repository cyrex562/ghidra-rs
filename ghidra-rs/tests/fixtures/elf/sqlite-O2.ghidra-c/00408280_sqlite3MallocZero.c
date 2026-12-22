
void * sqlite3MallocZero(size_t param_1)

{
  void *__s;
  void *pvVar1;
  
  __s = (void *)sqlite3Malloc();
  pvVar1 = (void *)0x0;
  if (__s != (void *)0x0) {
    pvVar1 = memset(__s,0,param_1);
  }
  return pvVar1;
}

