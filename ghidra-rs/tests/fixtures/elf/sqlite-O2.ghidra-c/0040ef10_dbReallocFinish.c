
void * dbReallocFinish(long param_1,void *param_2,undefined8 param_3)

{
  void *pvVar1;
  size_t __n;
  
  if (*(char *)(param_1 + 99) != '\0') {
    return (void *)0x0;
  }
  if ((param_2 < *(void **)(param_1 + 0x1e0)) || (*(void **)(param_1 + 0x1e8) <= param_2)) {
    pvVar1 = (void *)sqlite3Realloc(param_2,param_3);
    if (pvVar1 == (void *)0x0) {
      sqlite3OomFault(param_1);
    }
  }
  else {
    pvVar1 = (void *)sqlite3DbMallocRawNN(param_1,param_3);
    if (pvVar1 == (void *)0x0) {
      return (void *)0x0;
    }
    __n = 0x80;
    if (param_2 < *(void **)(param_1 + 0x1d8)) {
      __n = (size_t)*(ushort *)(param_1 + 0x19e);
    }
    pvVar1 = memcpy(pvVar1,param_2,__n);
    if (param_2 != (void *)0x0) {
      sqlite3DbFreeNN(param_1,param_2);
    }
  }
  return pvVar1;
}

