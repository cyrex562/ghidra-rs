
undefined8 renameUnmapExprCb(long *param_1,long param_2)

{
  long *plVar1;
  long *plVar2;
  
  plVar2 = *(long **)(*param_1 + 0x188);
  if (plVar2 != (long *)0x0) {
    plVar1 = plVar2;
    do {
      if (param_2 == *plVar1) {
        *plVar1 = 0;
        break;
      }
      plVar1 = (long *)plVar1[3];
    } while (plVar1 != (long *)0x0);
    if ((*(byte *)(param_2 + 7) & 3) == 0) {
      do {
        if (param_2 + 0x40 == *plVar2) {
          *plVar2 = 0;
          return 0;
        }
        plVar2 = (long *)plVar2[3];
      } while (plVar2 != (long *)0x0);
    }
  }
  return 0;
}

