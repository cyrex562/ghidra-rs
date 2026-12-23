
int pthread_getaffinity_np(pthread_t td,size_t size,cpu_set_t *set)

{
  int iVar1;
  
  iVar1 = do_getaffinity(td->tid,size,set);
  return -iVar1;
}

