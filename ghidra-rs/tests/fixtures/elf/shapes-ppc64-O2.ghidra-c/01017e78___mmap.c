
void * __mmap(void *start,size_t len,int prot,int flags,int fd,off_t off)

{
  int *piVar1;
  void *pvVar2;
  void *pvVar3;
  int iVar4;
  ulong uVar5;
  void *pvVar6;
  byte in_xer_so;
  byte bVar7;
  
                    /* Unresolved local var: long ret@[???] */
  uVar5 = (ulong)flags;
  if ((off & 0xfffU) == 0) {
    if (len < 0x7fffffffffffffff) {
      pvVar6 = (void *)0xfffffffffffffff4;
      bVar7 = in_xer_so & 1;
      if ((uVar5 & 0x10) != 0) {
        dummy();
        pvVar6 = (void *)0xffffffffffffffff;
      }
      syscall(0);
      pvVar2 = start;
      if ((bool)(bVar7 & 1)) {
        pvVar2 = (void *)-(long)start;
      }
      if ((uVar5 & 0x20) == 0) {
        pvVar6 = (void *)0xffffffffffffffff;
      }
      pvVar3 = pvVar2;
      if (((ulong)start | ~(ulong)pvVar2) == 0) {
        pvVar3 = pvVar6;
      }
      pvVar6 = (void *)FUN_01013e78(pvVar3,(ulong)start | ~(ulong)pvVar2,pvVar6,uVar5,(long)fd,off);
      return pvVar6;
    }
    piVar1 = __errno_location();
    iVar4 = 0xc;
  }
  else {
    piVar1 = __errno_location();
    iVar4 = 0x16;
  }
  *piVar1 = iVar4;
  return (void *)0xffffffffffffffff;
}

