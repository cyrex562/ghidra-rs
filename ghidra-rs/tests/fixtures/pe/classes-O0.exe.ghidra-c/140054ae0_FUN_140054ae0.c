
void FUN_140054ae0(undefined8 *param_1)

{
  if (param_1 != (undefined8 *)0x0) {
    if (9 < *(int *)(param_1 + 1)) {
      free(param_1);
      return;
    }
    FUN_140054a30(0);
    *param_1 = (&DAT_140073570)[*(int *)(param_1 + 1)];
    (&DAT_140073570)[*(int *)(param_1 + 1)] = param_1;
    if (DAT_140073500 == 2) {
                    /* WARNING: Could not recover jumptable at 0x000140054b37. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140073510);
      return;
    }
  }
  return;
}

