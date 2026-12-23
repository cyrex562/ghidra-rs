
void jump_out(int param_1)

{
  if (param_1 < 5) {
    param_1 = 4;
  }
                    /* WARNING: Subroutine does not return */
  longjmp((__jmp_buf_tag *)g_jb,param_1 * 10);
}

