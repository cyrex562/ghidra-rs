
void memdbDlError(long param_1)

{
                    /* WARNING: Could not recover jumptable at 0x010f3cb4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*(long *)(param_1 + 0x20) + 0x50))();
  return;
}

