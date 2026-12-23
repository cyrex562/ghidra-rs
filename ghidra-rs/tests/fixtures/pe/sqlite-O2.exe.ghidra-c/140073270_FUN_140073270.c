
void FUN_140073270(longlong *param_1,int *param_2,char param_3)

{
  longlong *plVar1;
  
  if (param_2 != (int *)0x0) {
    if (param_3 != '\0') {
      if (*param_1 == 0) {
        plVar1 = (longlong *)FUN_140002c10(0x18);
      }
      else {
        plVar1 = FUN_14001cfd0(*param_1,0x18);
      }
      if (plVar1 == (longlong *)0x0) {
        FUN_1400508e0(*param_1,param_2);
        return;
      }
      *plVar1 = param_1[0x30];
      param_1[0x30] = (longlong)plVar1;
      plVar1[1] = (longlong)param_2;
      plVar1[2] = (longlong)FUN_1400508e0;
    }
    if ((int)param_1[6] == 0) {
      *(longlong *)(param_2 + 2) = param_1[0x2f];
      param_1[0x2f] = (longlong)param_2;
    }
  }
  return;
}

