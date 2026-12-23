
undefined8 * FUN_140005750(longlong *param_1,ulonglong param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  
  if (*(char *)((longlong)param_1 + 0x1c) == '\0') {
    if ((*(uint *)(param_1 + 2) < param_2) && (*(uint *)((longlong)param_1 + 0x14) < param_2)) {
      *(undefined1 *)((longlong)param_1 + 0x1c) = 0x12;
      if (*(uint *)((longlong)param_1 + 0x14) != 0) {
        FUN_140005c40(param_1);
      }
      if ((*param_1 != 0) && (lVar1 = *(longlong *)(*param_1 + 0x160), lVar1 != 0)) {
        *(undefined4 *)(lVar1 + 0x18) = 0x12;
        *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + 1;
      }
    }
    else {
      if (*param_1 == 0) {
        puVar2 = (undefined8 *)FUN_140002c10(param_2);
      }
      else {
        puVar2 = FUN_14001cfd0(*param_1,param_2);
      }
      if (puVar2 != (undefined8 *)0x0) {
        return puVar2;
      }
      *(undefined1 *)((longlong)param_1 + 0x1c) = 7;
      if (*(int *)((longlong)param_1 + 0x14) != 0) {
        FUN_140005c40(param_1);
      }
    }
  }
  return (undefined8 *)0x0;
}

