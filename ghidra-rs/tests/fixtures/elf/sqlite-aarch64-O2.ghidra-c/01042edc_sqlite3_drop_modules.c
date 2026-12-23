
undefined8 sqlite3_drop_modules(long param_1,long *param_2)

{
  int iVar1;
  char *__s1;
  char *__s2;
  long *plVar2;
  long lVar3;
  long *plVar4;
  
  plVar2 = *(long **)(param_1 + 0x220);
joined_r0x01042ef4:
  do {
    if (plVar2 == (long *)0x0) {
      return 0;
    }
    lVar3 = plVar2[2];
    plVar2 = (long *)*plVar2;
    if ((param_2 != (long *)0x0) && (__s1 = (char *)*param_2, __s1 != (char *)0x0)) {
      __s2 = *(char **)(lVar3 + 8);
      plVar4 = param_2;
      do {
        plVar4 = plVar4 + 1;
        iVar1 = strcmp(__s1,__s2);
        if (iVar1 == 0) goto joined_r0x01042ef4;
        __s1 = (char *)*plVar4;
      } while (__s1 != (char *)0x0);
    }
    sqlite3VtabCreateModule(param_1,*(undefined8 *)(lVar3 + 8),0,0,0);
    if (*(char *)(param_1 + 99) != '\0') {
      apiHandleError(param_1,0);
    }
  } while( true );
}

