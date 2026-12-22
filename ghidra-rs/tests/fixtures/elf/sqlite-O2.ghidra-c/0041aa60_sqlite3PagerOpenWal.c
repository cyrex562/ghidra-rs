
undefined8 sqlite3PagerOpenWal(long param_1,undefined4 *param_2)

{
  long *plVar1;
  undefined8 uVar2;
  
  if ((*(char *)(param_1 + 0x10) != '\0') || (*(long *)(param_1 + 0x120) != 0)) {
    *param_2 = 1;
    return 0;
  }
  if ((*(char *)(param_1 + 0x11) != '\0') ||
     ((*(char *)(param_1 + 8) == '\0' &&
      ((*(int *)**(undefined8 **)(param_1 + 0x48) < 2 ||
       (*(long *)((int *)**(undefined8 **)(param_1 + 0x48) + 0x1a) == 0)))))) {
    return 0xe;
  }
  plVar1 = *(long **)(param_1 + 0x50);
  if (*plVar1 != 0) {
    (**(code **)(*plVar1 + 8))(plVar1);
    *plVar1 = 0;
  }
  uVar2 = pagerOpenWal(param_1);
  if ((int)uVar2 == 0) {
    *(undefined1 *)(param_1 + 9) = 5;
    *(undefined1 *)(param_1 + 0x15) = 0;
  }
  return uVar2;
}

