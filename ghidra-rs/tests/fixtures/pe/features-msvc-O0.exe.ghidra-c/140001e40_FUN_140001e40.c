
void FUN_140001e40(int param_1)

{
  if (3 < param_1) {
                    /* WARNING: Subroutine does not return */
    longjmp((_JBTYPE *)&DAT_1400071a0,param_1 * 10);
  }
  FUN_140001e40(param_1 + 1);
  return;
}

