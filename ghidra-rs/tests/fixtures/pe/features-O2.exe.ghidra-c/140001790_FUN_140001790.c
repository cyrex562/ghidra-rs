
void FUN_140001790(int param_1)

{
  int iVar1;
  
  iVar1 = 4;
  if (4 < param_1) {
    iVar1 = param_1;
  }
                    /* WARNING: Subroutine does not return */
  longjmp((_JBTYPE *)&DAT_140038070,iVar1 * 10);
}

