
int __lsysinfo(sysinfo *info)

{
  int iVar1;
  byte in_cr0;
  
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    info = (sysinfo *)-(long)info;
  }
  iVar1 = FUN_01013e78(info);
  return iVar1;
}

