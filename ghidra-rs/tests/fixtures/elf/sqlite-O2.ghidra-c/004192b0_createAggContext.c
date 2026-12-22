
undefined8 createAggContext(long param_1,ulong param_2)

{
  undefined8 *puVar1;
  void *__s;
  
  puVar1 = *(undefined8 **)(param_1 + 0x10);
  if ((int)param_2 < 1) {
    if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(puVar1 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar1);
    }
    puVar1[2] = 0;
  }
  else {
    if (*(int *)(puVar1 + 4) < (int)param_2) {
      sqlite3VdbeMemGrow(puVar1,param_2,0);
      param_2 = param_2 & 0xffffffff;
      __s = (void *)puVar1[2];
    }
    else {
      __s = (void *)puVar1[3];
      puVar1[2] = __s;
    }
    *(undefined2 *)(puVar1 + 1) = 0x2000;
    *puVar1 = *(undefined8 *)(param_1 + 8);
    if (__s != (void *)0x0) {
      memset(__s,0,(long)(int)param_2);
      return puVar1[2];
    }
  }
  return 0;
}

