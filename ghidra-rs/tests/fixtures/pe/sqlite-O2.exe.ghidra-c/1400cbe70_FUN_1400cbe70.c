
undefined8 FUN_1400cbe70(longlong *param_1,char *param_2)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong *plVar3;
  
  if (((*param_2 == -0x5a) && ((param_2[7] & 3U) == 0)) &&
     (plVar1 = (longlong *)param_1[5], plVar1[2] == *(longlong *)(param_2 + 0x40))) {
    plVar2 = *(longlong **)(*param_1 + 0x188);
    if (plVar2 != (longlong *)0x0) {
      if ((char *)*plVar2 == param_2 + 0x40) {
        plVar3 = (longlong *)(*param_1 + 0x188);
      }
      else {
        do {
          plVar3 = plVar2;
          plVar2 = (longlong *)plVar3[3];
          if (plVar2 == (longlong *)0x0) {
            return 0;
          }
        } while ((char *)*plVar2 != param_2 + 0x40);
        if (plVar1 == (longlong *)0x0) {
          return 0;
        }
        plVar3 = plVar3 + 3;
      }
      *plVar3 = plVar2[3];
      plVar2[3] = *plVar1;
      *plVar1 = (longlong)plVar2;
      *(int *)(plVar1 + 1) = (int)plVar1[1] + 1;
    }
  }
  return 0;
}

