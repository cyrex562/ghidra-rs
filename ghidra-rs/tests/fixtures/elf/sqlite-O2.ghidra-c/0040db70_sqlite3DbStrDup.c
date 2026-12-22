
void * sqlite3DbStrDup(long param_1,char *param_2)

{
  size_t sVar1;
  void *__dest;
  void *pvVar2;
  
  if (param_2 == (char *)0x0) {
    return (void *)0x0;
  }
  sVar1 = strlen(param_2);
  sVar1 = sVar1 + 1;
  if (param_1 == 0) {
    __dest = (void *)sqlite3Malloc(sVar1);
  }
  else {
    __dest = (void *)sqlite3DbMallocRawNN(param_1,sVar1);
  }
  pvVar2 = (void *)0x0;
  if (__dest != (void *)0x0) {
    pvVar2 = memcpy(__dest,param_2,sVar1);
  }
  return pvVar2;
}

