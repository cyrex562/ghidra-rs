
undefined8 FUN_14008a290(longlong *param_1,longlong param_2)

{
  longlong *plVar1;
  longlong *plVar2;
  
  plVar1 = *(longlong **)(*param_1 + 0x188);
  if (plVar1 != (longlong *)0x0) {
    plVar2 = plVar1;
    do {
      if (*plVar2 == param_2) {
        *plVar2 = 0;
        if ((*(byte *)(param_2 + 7) & 3) != 0) {
          return 0;
        }
        goto LAB_14008a2d3;
      }
      plVar2 = (longlong *)plVar2[3];
    } while (plVar2 != (longlong *)0x0);
    if ((*(byte *)(param_2 + 7) & 3) == 0) {
LAB_14008a2d3:
      do {
        if (*plVar1 == param_2 + 0x40) {
          *plVar1 = 0;
          return 0;
        }
        plVar1 = (longlong *)plVar1[3];
      } while (plVar1 != (longlong *)0x0);
    }
  }
  return 0;
}

