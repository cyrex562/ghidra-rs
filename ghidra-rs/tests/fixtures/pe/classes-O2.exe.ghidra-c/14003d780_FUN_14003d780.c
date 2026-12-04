
longlong FUN_14003d780(longlong param_1)

{
  longlong lVar1;
  
  lVar1 = param_1;
  if (*(char *)(param_1 + 0x20) == '\0') {
    *(undefined1 *)(param_1 + 0x20) = 1;
    lVar1 = (**(code **)(**(longlong **)(param_1 + 0x18) + 0x18))();
    *(undefined1 *)(param_1 + 0x20) = 0;
  }
  return lVar1;
}

