
void apply_small(int param_1,undefined4 param_2)

{
                    /* WARNING: Could not emulate address calculation at 0x010116c4 */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)(&small_ops)[param_1 % 3])(param_2);
  return;
}

