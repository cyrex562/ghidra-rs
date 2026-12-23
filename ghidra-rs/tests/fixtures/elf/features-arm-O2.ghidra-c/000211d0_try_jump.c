
void try_jump(undefined4 param_1)

{
  int iVar1;
  
  iVar1 = _setjmp((__jmp_buf_tag *)g_jb);
  if (iVar1 == 0) {
                    /* WARNING: Subroutine does not return */
    jump_out(param_1);
  }
  return;
}

