
void jump_out(int param_1)

{
  if (3 < param_1) {
                    /* WARNING: Subroutine does not return */
    longjmp((__jmp_buf_tag *)g_jb,param_1 * 10);
  }
  jump_out(param_1 + 1);
  return;
}

