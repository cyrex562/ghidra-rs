
long * pcacheFetchFinishWithInit(long param_1,undefined4 param_2,long *param_3)

{
  short sVar1;
  long *plVar2;
  long lVar3;
  
  plVar2 = (long *)param_3[1];
  do {
    plVar2[8] = 0;
    plVar2[5] = 0;
    plVar2[4] = 0;
    plVar2[7] = 0;
    plVar2[6] = 0;
    lVar3 = *param_3;
    *(undefined4 *)(plVar2 + 6) = param_2;
    *(undefined2 *)((long)plVar2 + 0x34) = 1;
    *plVar2 = (long)param_3;
    plVar2[1] = lVar3;
    plVar2[9] = 0;
    plVar2[2] = (long)(plVar2 + 9);
    plVar2[3] = param_1;
    plVar2 = (long *)param_3[1];
  } while (*plVar2 == 0);
  sVar1 = *(short *)((long)plVar2 + 0x36);
  *(int *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + 1;
  *(short *)((long)plVar2 + 0x36) = sVar1 + 1;
  return plVar2;
}

