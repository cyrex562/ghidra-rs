
void jump_out(int param_1)

{
  int iVar1;
  
  iVar1 = 4;
  if (4 < param_1) {
    iVar1 = param_1;
  }
                    /* WARNING: Subroutine does not return */
  longjmp((__jmp_buf_tag *)g_jb,iVar1 * 10);
}

