
void FUN_140039110(undefined8 *param_1)

{
  if (param_1 < &DAT_140072450 && (undefined8 *)0x14007224f < param_1) {
    FUN_140039020((longlong)param_1);
    return;
  }
  free(param_1);
  return;
}

