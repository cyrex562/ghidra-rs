
undefined8 pagerUnlockDb(long param_1,undefined1 param_2)

{
  undefined8 uVar1;
  
  if (**(long **)(param_1 + 0x48) != 0) {
    if (*(char *)(param_1 + 0x11) == '\0') {
      uVar1 = (**(code **)(**(long **)(param_1 + 0x48) + 0x40))();
      if (*(char *)(param_1 + 0x16) != '\x05') {
        *(undefined1 *)(param_1 + 0x16) = param_2;
      }
      *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
      return uVar1;
    }
    if (*(char *)(param_1 + 0x16) != '\x05') {
      *(undefined1 *)(param_1 + 0x16) = param_2;
    }
  }
  *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
  return 0;
}

