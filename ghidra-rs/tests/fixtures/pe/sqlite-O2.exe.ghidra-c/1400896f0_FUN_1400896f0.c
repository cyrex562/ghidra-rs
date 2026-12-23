
longlong FUN_1400896f0(longlong *param_1,undefined *param_2,longlong param_3)

{
  longlong *plVar1;
  
  if (*param_1 == 0) {
    plVar1 = (longlong *)FUN_140002c10(0x18);
  }
  else {
    plVar1 = FUN_14001cfd0(*param_1,0x18);
  }
  if (plVar1 == (longlong *)0x0) {
    (*(code *)param_2)(*param_1,param_3);
    param_3 = 0;
  }
  else {
    *plVar1 = param_1[0x30];
    param_1[0x30] = (longlong)plVar1;
    plVar1[1] = param_3;
    plVar1[2] = (longlong)param_2;
  }
  return param_3;
}

