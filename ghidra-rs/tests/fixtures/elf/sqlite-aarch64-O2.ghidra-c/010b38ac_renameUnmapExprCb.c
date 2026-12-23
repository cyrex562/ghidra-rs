
undefined8 renameUnmapExprCb(long *param_1,long param_2)

{
  long *plVar1;
  long *plVar2;
  
  plVar1 = *(long **)(*param_1 + 0x188);
  if (plVar1 != (long *)0x0) {
    plVar2 = plVar1;
    do {
      if (*plVar2 == param_2) {
        *plVar2 = 0;
        break;
      }
      plVar2 = (long *)plVar2[3];
    } while (plVar2 != (long *)0x0);
    if ((*(byte *)(param_2 + 7) & 3) == 0) {
      do {
        if (*plVar1 == param_2 + 0x40) {
          *plVar1 = 0;
          return 0;
        }
        plVar1 = (long *)plVar1[3];
      } while (plVar1 != (long *)0x0);
    }
  }
  return 0;
}

