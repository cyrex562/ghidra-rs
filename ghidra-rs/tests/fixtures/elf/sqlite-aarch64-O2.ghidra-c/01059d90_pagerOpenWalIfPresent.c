
undefined8 pagerOpenWalIfPresent(long *param_1)

{
  undefined8 uVar1;
  uint uVar2;
  long lVar3;
  code *pcVar4;
  long *plVar5;
  int local_2c;
  long local_28;
  
  if ((char)param_1[2] != '\0') {
    return 0;
  }
  uVar1 = (**(code **)(*param_1 + 0x38))(*param_1,param_1[0x25],0,&local_2c);
  if ((int)uVar1 != 0) {
    return uVar1;
  }
  if (local_2c == 0) {
    if (*(char *)((long)param_1 + 9) == '\x05') {
      *(undefined1 *)((long)param_1 + 9) = 0;
      return 0;
    }
    return 0;
  }
  lVar3 = param_1[0x24];
  if (((lVar3 == 0) || (*(short *)(lVar3 + 0x3c) < 0)) ||
     (uVar2 = *(uint *)(lVar3 + 0x5c), uVar2 == 0)) {
    lVar3 = *(long *)param_1[9];
    if (lVar3 == 0) goto LAB_01059e80;
    local_28 = 0;
    uVar1 = (**(code **)(lVar3 + 0x30))((long *)param_1[9],&local_28);
    if ((int)uVar1 != 0) {
      return uVar1;
    }
    lVar3 = param_1[0x18];
    uVar2 = 0;
    if (lVar3 != 0) {
      uVar2 = (uint)((local_28 + lVar3 + -1) / lVar3);
    }
  }
  if (*(uint *)((long)param_1 + 0xbc) < uVar2) {
    *(uint *)((long)param_1 + 0xbc) = uVar2;
  }
  else if (uVar2 == 0) {
LAB_01059e80:
    pcVar4 = *(code **)(*param_1 + 0x30);
    if (pcVar4 == (code *)0x0) {
      return 0;
    }
    uVar1 = (*pcVar4)(*param_1,param_1[0x25],0);
    return uVar1;
  }
  if ((*(char *)((long)param_1 + 0x11) != '\0') ||
     (((char)param_1[1] == '\0' &&
      ((**(int **)param_1[9] < 2 || (*(long *)(*(int **)param_1[9] + 0x1a) == 0)))))) {
    return 0xe;
  }
  plVar5 = (long *)param_1[10];
  if (*plVar5 != 0) {
    (**(code **)(*plVar5 + 8))(plVar5);
    *plVar5 = 0;
  }
  uVar1 = pagerOpenWal(param_1);
  if ((int)uVar1 == 0) {
    *(undefined1 *)((long)param_1 + 0x15) = 0;
    *(undefined1 *)((long)param_1 + 9) = 5;
    return uVar1;
  }
  return uVar1;
}

