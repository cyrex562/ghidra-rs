
int try_jump(undefined4 param_1)

{
  int local_14;
  
  local_14 = _setjmp((__jmp_buf_tag *)g_jb);
  if (local_14 == 0) {
    jump_out(param_1);
    local_14 = -1;
  }
  return local_14;
}

