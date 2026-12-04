
void FUN_140052090(undefined8 *param_1)

{
  if (param_1 != (undefined8 *)0x0) {
    if (9 < *(int *)(param_1 + 1)) {
      free(param_1);
      return;
    }
    FUN_140051fe0(0);
    *param_1 = (&DAT_140070570)[*(int *)(param_1 + 1)];
    (&DAT_140070570)[*(int *)(param_1 + 1)] = param_1;
    if (DAT_140070500 == 2) {
                    /* WARNING: Could not recover jumptable at 0x0001400520e7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
      return;
    }
  }
  return;
}

