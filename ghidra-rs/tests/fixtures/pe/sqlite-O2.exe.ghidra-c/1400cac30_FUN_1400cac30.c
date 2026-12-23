
undefined8 FUN_1400cac30(longlong *param_1,char *param_2)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong lVar4;
  longlong *plVar3;
  
  plVar1 = (longlong *)param_1[5];
  if (*param_2 == -0x5a) {
    if (*(int *)((longlong)plVar1 + 0xc) != (int)*(short *)(param_2 + 0x30)) {
      return 0;
    }
    if ((param_2[7] & 3U) != 0) {
      return 0;
    }
    if (plVar1[2] != *(longlong *)(param_2 + 0x40)) {
      return 0;
    }
    lVar4 = *param_1;
    plVar2 = *(longlong **)(lVar4 + 0x188);
    if (plVar2 == (longlong *)0x0) {
      return 0;
    }
    if ((char *)*plVar2 == param_2) goto LAB_1400cacee;
    do {
      plVar3 = plVar2;
      plVar2 = (longlong *)plVar3[3];
      if (plVar2 == (longlong *)0x0) {
        return 0;
      }
    } while ((char *)*plVar2 != param_2);
  }
  else {
    if (*param_2 != 'M') {
      return 0;
    }
    if (*(int *)((longlong)plVar1 + 0xc) != (int)*(short *)(param_2 + 0x30)) {
      return 0;
    }
    lVar4 = *param_1;
    if (*(longlong *)(lVar4 + 0xa8) != plVar1[2]) {
      return 0;
    }
    plVar2 = *(longlong **)(lVar4 + 0x188);
    if (plVar2 == (longlong *)0x0) {
      return 0;
    }
    if ((char *)*plVar2 == param_2) {
LAB_1400cacee:
      plVar3 = (longlong *)(lVar4 + 0x188);
      goto LAB_1400cacf5;
    }
    do {
      plVar3 = plVar2;
      plVar2 = (longlong *)plVar3[3];
      if (plVar2 == (longlong *)0x0) {
        return 0;
      }
    } while ((char *)*plVar2 != param_2);
  }
  if (plVar1 == (longlong *)0x0) {
    return 0;
  }
  plVar3 = plVar3 + 3;
LAB_1400cacf5:
  *plVar3 = plVar2[3];
  plVar2[3] = *plVar1;
  *plVar1 = (longlong)plVar2;
  *(int *)(plVar1 + 1) = (int)plVar1[1] + 1;
  return 0;
}

