
void FUN_14003d820(longlong param_1,longlong *param_2)

{
  if (*(char *)(param_1 + 0x20) == '\0') {
    *(undefined1 *)(param_1 + 0x20) = 1;
    (**(code **)(*param_2 + 0x18))(param_2,*(undefined8 *)(param_1 + 0x18));
    *(undefined1 *)(param_1 + 0x20) = 0;
  }
  return;
}

