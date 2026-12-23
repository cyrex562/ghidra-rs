
undefined8 unixSetSystemCall(undefined8 param_1,char *param_2,long param_3)

{
  int iVar1;
  undefined8 uVar2;
  long *plVar3;
  long lVar4;
  
  if (param_2 == (char *)0x0) {
    plVar3 = &DAT_01118720;
    lVar4 = 0x1d;
    do {
      if (*plVar3 != 0) {
        plVar3[-1] = *plVar3;
      }
      lVar4 = lVar4 + -1;
      plVar3 = plVar3 + 3;
    } while (lVar4 != 0);
    uVar2 = 0;
  }
  else {
    plVar3 = &DAT_01118720;
    lVar4 = 0x1d;
    do {
      iVar1 = strcmp(param_2,(char *)plVar3[-2]);
      if (iVar1 == 0) {
        lVar4 = *plVar3;
        if (lVar4 == 0) {
          lVar4 = plVar3[-1];
          *plVar3 = lVar4;
        }
        if (param_3 != 0) {
          lVar4 = param_3;
        }
        plVar3[-1] = lVar4;
        return 0;
      }
      lVar4 = lVar4 + -1;
      plVar3 = plVar3 + 3;
    } while (lVar4 != 0);
    uVar2 = 0xc;
  }
  return uVar2;
}

