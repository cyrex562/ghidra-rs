
undefined8 sqlite3PagerOpenWal(long param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  long *plVar2;
  
  if ((*(char *)(param_1 + 0x10) != '\0') || (*(long *)(param_1 + 0x120) != 0)) {
    *param_2 = 1;
    return 0;
  }
  if (*(char *)(param_1 + 0x11) != '\0') {
    return 0xe;
  }
  if ((*(char *)(param_1 + 8) == '\0') &&
     ((*(int *)**(undefined8 **)(param_1 + 0x48) < 2 ||
      (*(long *)((int *)**(undefined8 **)(param_1 + 0x48) + 0x1a) == 0)))) {
    uVar1 = 0xe;
  }
  else {
    plVar2 = *(long **)(param_1 + 0x50);
    if (*plVar2 != 0) {
      (**(code **)(*plVar2 + 8))(plVar2);
      *plVar2 = 0;
    }
    uVar1 = pagerOpenWal();
    if ((int)uVar1 == 0) {
      *(undefined1 *)(param_1 + 0x15) = 0;
      *(undefined1 *)(param_1 + 9) = 5;
    }
  }
  return uVar1;
}

