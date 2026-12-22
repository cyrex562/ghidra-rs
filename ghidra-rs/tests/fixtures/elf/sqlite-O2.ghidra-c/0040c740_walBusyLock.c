
undefined8
walBusyLock(long param_1,code *param_2,undefined8 param_3,undefined4 param_4,undefined4 param_5)

{
  int iVar1;
  undefined8 uVar2;
  
  do {
    if (*(char *)(param_1 + 0x3f) != '\0') {
      return 0;
    }
    uVar2 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                      (*(long **)(param_1 + 8),param_4,param_5,10);
    if ((int)uVar2 != 5) {
      return uVar2;
    }
    if (param_2 == (code *)0x0) {
      return uVar2;
    }
    iVar1 = (*param_2)(param_3);
  } while (iVar1 != 0);
  return 5;
}

