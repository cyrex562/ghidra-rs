
void FUN_140001bc0(int param_1)

{
  if (3 < param_1) {
                    /* WARNING: Subroutine does not return */
    longjmp((_JBTYPE *)&DAT_140038070,param_1 * 10);
  }
  FUN_140001bc0(param_1 + 1);
  return;
}

