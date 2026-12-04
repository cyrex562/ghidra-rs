
void FUN_140001d00(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400552c8;
  param_1[2] = &PTR_FUN_1400552f8;
  *(undefined4 *)((longlong)param_1 + 0x1c) = 0xffffffff;
  FUN_140004d10(param_1);
  return;
}

