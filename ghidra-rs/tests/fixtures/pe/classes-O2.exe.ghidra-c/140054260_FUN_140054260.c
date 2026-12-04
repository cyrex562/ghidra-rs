
void FUN_140054260(longlong param_1)

{
  *(undefined4 *)(param_1 + 4) = *(undefined4 *)(param_1 + -4);
  *(int *)(param_1 + 8) = 1 << ((byte)*(undefined4 *)(param_1 + -4) & 0x1f);
  FUN_140052090((undefined8 *)(param_1 + -4));
  return;
}

