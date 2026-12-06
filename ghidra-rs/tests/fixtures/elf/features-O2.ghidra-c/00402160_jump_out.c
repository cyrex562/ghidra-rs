
void jump_out(int param_1)

{
  if (param_1 < 4) {
    param_1 = 4;
  }
                    /* WARNING: Subroutine does not return */
  __longjmp_chk(g_jb,param_1 * 10);
}

