
void FUN_1400016e0(int param_1)

{
  if (param_1 < 4) {
    param_1 = 4;
  }
                    /* WARNING: Subroutine does not return */
  longjmp((_JBTYPE *)&DAT_140006120,param_1 * 10);
}

