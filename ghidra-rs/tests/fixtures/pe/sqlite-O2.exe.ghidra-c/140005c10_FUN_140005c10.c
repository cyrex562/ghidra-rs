
undefined8 FUN_140005c10(longlong param_1)

{
  if ((param_1 == 0) || ((ulonglong)*(uint *)(param_1 + 0x18) == 0)) {
    return 0;
  }
  *(undefined1 *)(*(longlong *)(param_1 + 8) + (ulonglong)*(uint *)(param_1 + 0x18)) = 0;
  return *(undefined8 *)(param_1 + 8);
}

