
void FUN_004016c0(int param_1)

{
  if (param_1 < 4) {
    param_1 = 4;
  }
                    /* WARNING: Subroutine does not return */
  longjmp((int *)&DAT_004050f8,param_1 * 10);
}

