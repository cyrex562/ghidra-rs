
int _sched_getaffinity(pid_t tid,size_t size,cpu_set_t *set)

{
  int iVar1;
  long lVar2;
  
                    /* local function entry for global function sched_getaffinity at
                       {@address 01017dc8} */
  iVar1 = _do_getaffinity(tid,size,set);
  lVar2 = ___syscall_ret((long)iVar1);
  return (int)lVar2;
}

