
void memdbDlError(long param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00403bd8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*(long *)(param_1 + 0x20) + 0x50))();
  return;
}

