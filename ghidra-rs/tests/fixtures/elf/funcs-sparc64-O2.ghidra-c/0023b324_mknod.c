
/* WARNING: Removing unreachable block (ram,0x0023b324) */
/* WARNING: Removing unreachable block (ram,0x0023b338) */

int mknod(char *__path,__mode_t __mode,__dev_t __dev)

{
  int iVar1;
  __dev_t local_res7f7 [171];
  
  iVar1 = __xmknod(1,__path,__mode,local_res7f7);
  return iVar1;
}

