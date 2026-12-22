
int __munmap(void *start,size_t len)

{
  int iVar1;
  byte in_cr0;
  
  dummy();
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    start = (void *)-(long)start;
  }
  iVar1 = FUN_01013e78(start,len);
  return iVar1;
}

