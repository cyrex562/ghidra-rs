
void FUN_140036590(undefined8 *param_1)

{
  if (param_1 < &DAT_14006f450 && (undefined8 *)0x14006f24f < param_1) {
    FUN_1400365d0((longlong)param_1);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400365bc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  _aligned_free(param_1);
  return;
}

