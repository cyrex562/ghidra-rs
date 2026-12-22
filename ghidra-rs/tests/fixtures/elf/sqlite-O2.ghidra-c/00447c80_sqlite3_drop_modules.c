
undefined8 sqlite3_drop_modules(long param_1,long *param_2)

{
  char *pcVar1;
  int iVar2;
  char *__s2;
  undefined8 *puVar3;
  char *__s1;
  long *plVar4;
  
  puVar3 = *(undefined8 **)(param_1 + 0x220);
  do {
    if (puVar3 == (undefined8 *)0x0) {
      return 0;
    }
    plVar4 = puVar3 + 2;
    puVar3 = (undefined8 *)*puVar3;
    __s2 = *(char **)(*plVar4 + 8);
    if (param_2 != (long *)0x0) {
      pcVar1 = (char *)*param_2;
      while (pcVar1 != (char *)0x0) {
        __s1 = pcVar1;
        plVar4 = param_2;
        while( true ) {
          plVar4 = plVar4 + 1;
          iVar2 = strcmp(__s1,__s2);
          if (iVar2 == 0) break;
          __s1 = (char *)*plVar4;
          if (__s1 == (char *)0x0) goto LAB_00447d10;
        }
        if (puVar3 == (undefined8 *)0x0) {
          return 0;
        }
        plVar4 = puVar3 + 2;
        puVar3 = (undefined8 *)*puVar3;
        __s2 = *(char **)(*plVar4 + 8);
      }
    }
LAB_00447d10:
    sqlite3VtabCreateModule(param_1,__s2,0,0,0);
    if (*(char *)(param_1 + 99) != '\0') {
      apiHandleError(param_1,0);
    }
  } while( true );
}

