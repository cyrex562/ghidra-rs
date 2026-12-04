
void FUN_1400523e0(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = *param_1 / 1000000;
                    /* WARNING: Could not recover jumptable at 0x000140052417. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  Sleep((uint)(lVar1 * 1000000 < *param_1) + (int)lVar1);
  return;
}

