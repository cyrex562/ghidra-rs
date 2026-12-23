
undefined8 FUN_140020860(longlong param_1,longlong param_2,int param_3,longlong *param_4)

{
  longlong *plVar1;
  longlong lVar2;
  
  plVar1 = *(longlong **)(param_1 + 8);
  if ((*plVar1 < param_3 + param_2) || ((*(byte *)((longlong)plVar1 + 0x2c) & 2) != 0)) {
    lVar2 = 0;
  }
  else {
    *(int *)(plVar1 + 5) = (int)plVar1[5] + 1;
    lVar2 = param_2 + plVar1[3];
  }
  *param_4 = lVar2;
  return 0;
}

