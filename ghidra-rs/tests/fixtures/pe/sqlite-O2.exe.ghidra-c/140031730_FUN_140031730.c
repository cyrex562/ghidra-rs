
undefined4 FUN_140031730(undefined8 *param_1)

{
  longlong *plVar1;
  char *pcVar2;
  longlong lVar3;
  int iVar4;
  longlong lVar5;
  
  plVar1 = (longlong *)*param_1;
  lVar3 = plVar1[0x10];
  if (lVar3 != 0) {
    iVar4 = *(int *)((longlong)plVar1 + 0x2c);
    if (0 < iVar4) {
      lVar5 = 0;
      do {
        pcVar2 = *(char **)(lVar3 + lVar5 * 8);
        if (pcVar2 != (char *)0x0) {
          FUN_140031940(plVar1,pcVar2);
          lVar3 = plVar1[0x10];
          *(undefined8 *)(lVar3 + lVar5 * 8) = 0;
          iVar4 = *(int *)((longlong)plVar1 + 0x2c);
        }
        lVar5 = lVar5 + 1;
      } while (lVar5 < iVar4);
    }
  }
  plVar1[0x12] = param_1[2];
  *(undefined4 *)(plVar1 + 0x13) = *(undefined4 *)(param_1 + 0xb);
  plVar1[0xe] = param_1[4];
  *(undefined4 *)(plVar1 + 5) = *(undefined4 *)((longlong)param_1 + 0x5c);
  plVar1[0x10] = param_1[5];
  *(undefined4 *)((longlong)plVar1 + 0x2c) = *(undefined4 *)(param_1 + 10);
  lVar3 = *plVar1;
  *(undefined8 *)(lVar3 + 0x38) = param_1[8];
  plVar1[8] = param_1[0xd];
  *(undefined8 *)(lVar3 + 0x78) = param_1[0xe];
  FUN_140031820(lVar3,(int *)(plVar1 + 0x25),-1,0);
  plVar1[0x25] = param_1[9];
  param_1[9] = 0;
  return *(undefined4 *)((longlong)param_1 + 0x54);
}

