
void FUN_1400061b0(undefined8 param_1,longlong param_2,longlong param_3,undefined4 param_4)

{
  if (*(int *)(param_2 + 0x3c) == 0) {
    *(longlong *)(param_2 + 0x20) = param_3;
    *(undefined4 *)(param_2 + 0x30) = param_4;
    *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_2 + 0x50);
    *(undefined4 *)(param_2 + 0x3c) = 1;
    return;
  }
  if ((*(longlong *)(param_2 + 0x28) == *(longlong *)(param_2 + 0x50)) &&
     (*(longlong *)(param_2 + 0x20) == param_3)) {
    if (*(int *)(param_2 + 0x30) == 2) {
      *(undefined4 *)(param_2 + 0x30) = param_4;
      return;
    }
  }
  else {
    *(int *)(param_2 + 0x3c) = *(int *)(param_2 + 0x3c) + 1;
    *(undefined4 *)(param_2 + 0x30) = 2;
    *(undefined1 *)(param_2 + 0x4e) = 1;
  }
  return;
}

