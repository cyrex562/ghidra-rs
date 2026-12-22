
void * _mmap(void *start,size_t len,int prot,int flags,int fd,off_t off)

{
  int *piVar1;
  void *r;
  int iVar2;
  void *pvVar3;
  byte in_xer_so;
  byte bVar4;
  
                    /* local function entry for global function mmap at {@address 01017eb8} */
  if ((off & 0xfffU) == 0) {
    if (len < 0x7fffffffffffffff) {
      pvVar3 = (void *)0xfffffffffffffff4;
      bVar4 = in_xer_so & 1;
      if ((flags & 0x10U) != 0) {
        dummy();
        pvVar3 = (void *)0xffffffffffffffff;
      }
                    /* Unresolved local var: long r7@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r8@[???] */
      syscall(0);
      r = start;
      if ((bool)(bVar4 & 1)) {
        r = (void *)-(long)start;
      }
      if ((flags & 0x20U) == 0) {
        pvVar3 = (void *)0xffffffffffffffff;
      }
      if (start == (void *)0x0 && r == (void *)0xffffffffffffffff) {
        r = pvVar3;
      }
      pvVar3 = (void *)___syscall_ret((unsigned_long)r);
      return pvVar3;
    }
    piVar1 = __errno_location();
    iVar2 = 0xc;
  }
  else {
    piVar1 = __errno_location();
    iVar2 = 0x16;
  }
  *piVar1 = iVar2;
  return (void *)0xffffffffffffffff;
}

