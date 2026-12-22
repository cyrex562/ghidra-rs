
void * sqlite3DbStrNDup(undefined8 param_1,void *param_2,size_t param_3)

{
  void *__dest;
  void *pvVar1;
  
  if (param_2 == (void *)0x0) {
    return (void *)0x0;
  }
  __dest = (void *)sqlite3DbMallocRawNN(param_1,param_3 + 1);
  pvVar1 = (void *)0x0;
  if (__dest != (void *)0x0) {
    pvVar1 = memcpy(__dest,param_2,param_3);
    *(undefined1 *)((long)pvVar1 + param_3) = 0;
  }
  return pvVar1;
}

