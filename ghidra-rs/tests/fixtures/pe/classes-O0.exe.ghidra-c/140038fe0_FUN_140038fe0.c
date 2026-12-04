
void FUN_140038fe0(undefined8 *param_1)

{
  if (param_1 < &DAT_140072450 && (undefined8 *)0x14007224f < param_1) {
    FUN_140039020((longlong)param_1);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014003900c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  _aligned_free(param_1);
  return;
}

