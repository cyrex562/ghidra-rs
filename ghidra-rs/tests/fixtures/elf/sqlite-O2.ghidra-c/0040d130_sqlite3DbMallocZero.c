
void * sqlite3DbMallocZero(long param_1,size_t param_2)

{
  void *__s;
  void *pvVar1;
  
  if (param_1 == 0) {
    __s = (void *)sqlite3Malloc(param_2);
  }
  else {
    __s = (void *)sqlite3DbMallocRawNN();
  }
  pvVar1 = (void *)0x0;
  if (__s != (void *)0x0) {
    pvVar1 = memset(__s,0,param_2);
  }
  return pvVar1;
}

