
ulonglong * FUN_140081ed0(ulonglong *param_1,undefined8 *param_2,uint param_3)

{
  int *piVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong *puVar4;
  undefined8 *puVar5;
  
  uVar2 = *param_1;
  uVar3 = *(ulonglong *)(uVar2 + 0x30);
  *(ulonglong *)(uVar2 + 0x30) = uVar3 & 0xffffffffffffffbb | 0x40;
  FUN_140086490((longlong *)param_1,(longlong)param_2,0);
  *(ulonglong *)(uVar2 + 0x30) = uVar3;
  if ((int)param_1[6] != 0) {
    return (ulonglong *)0x0;
  }
  do {
    puVar5 = param_2;
    param_2 = (undefined8 *)puVar5[10];
  } while ((undefined8 *)puVar5[10] != (undefined8 *)0x0);
  puVar4 = FUN_14001cfd0(uVar2,0x68);
  if (puVar4 != (ulonglong *)0x0) {
    puVar4[5] = 0;
    puVar4[6] = 0;
    puVar4[7] = 0;
    puVar4[8] = 0;
    puVar4[0xb] = 0;
    puVar4[0xc] = 0;
    puVar4[9] = 0;
    puVar4[10] = 0;
    puVar4[3] = 0;
    puVar4[4] = 0;
    puVar4[1] = 0;
    puVar4[2] = 0;
    *(undefined4 *)((longlong)puVar4 + 0x2c) = 1;
    *puVar4 = 0;
    *(undefined2 *)((longlong)puVar4 + 0x3a) = 200;
    FUN_140088f80((longlong *)param_1,(uint *)puVar5[4],(undefined2 *)((longlong)puVar4 + 0x36),
                  puVar4 + 1);
    FUN_140089760(param_1,(longlong)puVar4,puVar5,(ulonglong)param_3);
    *(undefined2 *)((longlong)puVar4 + 0x34) = 0xffff;
    if (*(char *)(uVar2 + 99) == '\0') {
      return puVar4;
    }
    if (*(longlong *)(uVar2 + 0x300) == 0) {
      piVar1 = (int *)((longlong)puVar4 + 0x2c);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 != 0) {
        return (ulonglong *)0x0;
      }
    }
    FUN_140054e50(uVar2,puVar4);
  }
  return (ulonglong *)0x0;
}

