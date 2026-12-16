
int sched_getaffinity(pid_t tid,size_t size,cpu_set_t *set)

{
  unsigned_long r;
  long lVar1;
  
  r = do_getaffinity(tid,size,set);
  lVar1 = __syscall_ret(r);
  return lVar1;
}

