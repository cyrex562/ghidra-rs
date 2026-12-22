
void pcacheFetchFinishWithInit(long param_1,undefined4 param_2,long *param_3)

{
  long lVar1;
  long *plVar2;
  
  plVar2 = (long *)param_3[1];
  do {
    *(undefined1 (*) [16])(plVar2 + 6) = (undefined1  [16])0x0;
    plVar2[8] = 0;
    *(undefined1 (*) [16])(plVar2 + 4) = (undefined1  [16])0x0;
    lVar1 = *param_3;
    *plVar2 = (long)param_3;
    plVar2[1] = lVar1;
    plVar2[2] = (long)(plVar2 + 9);
    plVar2[9] = 0;
    plVar2[3] = param_1;
    *(undefined4 *)(plVar2 + 6) = param_2;
    *(undefined2 *)((long)plVar2 + 0x34) = 1;
    plVar2 = (long *)param_3[1];
  } while (*plVar2 == 0);
  *(int *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + 1;
  *(short *)((long)plVar2 + 0x36) = *(short *)((long)plVar2 + 0x36) + 1;
  return;
}

