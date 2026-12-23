
void FUN_140026530(longlong param_1,undefined4 param_2,longlong *param_3)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)param_3[1];
  do {
    plVar1[6] = 0;
    plVar1[7] = 0;
    plVar1[4] = 0;
    plVar1[5] = 0;
    plVar1[8] = 0;
    *plVar1 = (longlong)param_3;
    plVar1[1] = *param_3;
    plVar1[2] = (longlong)(plVar1 + 9);
    plVar1[9] = 0;
    plVar1[3] = param_1;
    *(undefined4 *)(plVar1 + 6) = param_2;
    *(undefined2 *)((longlong)plVar1 + 0x34) = 1;
    plVar1 = (longlong *)param_3[1];
  } while (*plVar1 == 0);
  *(int *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + 1;
  *(short *)((longlong)plVar1 + 0x36) = *(short *)((longlong)plVar1 + 0x36) + 1;
  return;
}

