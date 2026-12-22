
/* WARNING: Removing unreachable block (ram,0x0023b2fc) */
/* WARNING: Removing unreachable block (ram,0x0023b314) */

int mknodat(int __fd,char *__path,__mode_t __mode,__dev_t __dev)

{
  int iVar1;
  __dev_t local_res7f7 [171];
  
  iVar1 = __xmknodat(1,__fd,__path,__mode,local_res7f7);
  return iVar1;
}

