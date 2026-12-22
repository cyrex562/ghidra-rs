
int _do_getaffinity(pid_t tid,size_t size,cpu_set_t *set)

{
  ulong uVar1;
  ulong uVar2;
  byte in_cr0;
  
                    /* local function entry for global function do_getaffinity at
                       {@address 01017e14} */
  uVar1 = (ulong)tid;
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r3@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    uVar1 = -uVar1;
  }
  if ((long)uVar1 < 0) {
    uVar2 = uVar1;
  }
  else {
    uVar2 = 0;
    if (uVar1 < size) {
      fastMemset((____u8)((long)set->__bits + uVar1),0,size - uVar1);
    }
  }
  return (int)uVar2;
}

