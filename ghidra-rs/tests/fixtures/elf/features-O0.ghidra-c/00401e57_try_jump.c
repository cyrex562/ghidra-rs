
int try_jump(undefined4 param_1)

{
  int iVar1;
  
  iVar1 = _setjmp((__jmp_buf_tag *)g_jb);
  if (iVar1 == 0) {
    jump_out(param_1);
    iVar1 = -1;
  }
  return iVar1;
}

