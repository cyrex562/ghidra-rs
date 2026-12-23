
void pagerUnlockDb(long param_1,undefined1 param_2)

{
  long lVar1;
  
  lVar1 = **(long **)(param_1 + 0x48);
  if (lVar1 != 0) {
    if (*(char *)(param_1 + 0x11) == '\0') {
      (**(code **)(lVar1 + 0x40))(*(long **)(param_1 + 0x48));
    }
    if (*(char *)(param_1 + 0x16) != '\x05') {
      *(undefined1 *)(param_1 + 0x16) = param_2;
    }
  }
  *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
  return;
}

