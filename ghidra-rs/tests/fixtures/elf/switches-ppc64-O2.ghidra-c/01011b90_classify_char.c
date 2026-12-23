
/* WARNING: Control flow encountered bad instruction data */

void classify_char(long param_1)

{
  if (0x14 < (param_1 - 0x61U & 0xffffffff)) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
                    /* WARNING: Could not recover jumptable at 0x01011bb4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)(&DAT_01000264 + *(int *)(&DAT_01000264 + ((param_1 - 0x61U) * 4 & 0x3fffffffc))))();
  return;
}

