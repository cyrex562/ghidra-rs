
long ___syscall_ret(unsigned_long r)

{
  int *piVar1;
  
                    /* local function entry for global function __syscall_ret at {@address 01013ec0}
                        */
  if (r < 0xfffffffffffff001) {
    return r;
  }
  piVar1 = __errno_location();
  *piVar1 = -(int)r;
  return -1;
}

