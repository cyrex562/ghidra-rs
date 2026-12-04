
void FUN_1400366c0(undefined8 *param_1)

{
  if (param_1 < &DAT_14006f450 && (undefined8 *)0x14006f24f < param_1) {
    FUN_1400365d0((longlong)param_1);
    return;
  }
  free(param_1);
  return;
}

