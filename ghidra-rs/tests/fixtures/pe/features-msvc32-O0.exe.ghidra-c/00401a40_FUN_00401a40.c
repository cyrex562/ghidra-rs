
void __cdecl FUN_00401a40(int param_1)

{
  if (3 < param_1) {
                    /* WARNING: Subroutine does not return */
    longjmp((int *)&DAT_00405178,param_1 * 10);
  }
  FUN_00401a40(param_1 + 1);
  return;
}

