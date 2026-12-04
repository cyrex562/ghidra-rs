
void FUN_140006c60(undefined8 param_1,longlong param_2,longlong param_3,undefined4 param_4)

{
  if ((param_3 == *(longlong *)(param_2 + 8)) && (*(int *)(param_2 + 0x34) != 1)) {
    *(undefined4 *)(param_2 + 0x34) = param_4;
    return;
  }
  return;
}

