
void * __mmap(void *start,size_t len,int prot,int flags,int fd,off_t off)

{
  undefined4 in_register_00000018;
  longlong lVar1;
  int *piVar3;
  longlong lVar2;
  void *pvVar4;
  int iVar6;
  longlong lVar5;
  ulonglong in_r9;
  ulonglong in_r10;
  longlong lVar7;
  byte in_xer_so;
  byte bVar8;
  
                    /* Unresolved local var: long ret@[???] */
  lVar1 = CONCAT44(in_register_00000018,start);
  if ((in_r9 & 0xfffff000) == 0 && (in_r10 & 0xffffffff00000fff) == 0) {
    if (len < 0x7fffffff) {
      bVar8 = in_xer_so & 1;
      lVar7 = -0xc;
      if ((flags & 0x10U) != 0) {
        dummy();
        lVar7 = -1;
      }
                    /* Unresolved local var: long r8@[DW_OP_reg8(r8)]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r7@[???] */
      syscall(0);
      lVar2 = lVar1;
      if ((bool)(bVar8 & 1)) {
        lVar2 = -lVar1;
      }
      lVar5 = -1;
      if ((flags & 0x20U) != 0) {
        lVar5 = lVar7;
      }
      if (lVar1 == 0 && lVar2 == -1) {
        lVar2 = lVar5;
      }
      pvVar4 = (void *)__syscall_ret((unsigned_long)lVar2);
      return pvVar4;
    }
    piVar3 = __errno_location();
    iVar6 = 0xc;
  }
  else {
    piVar3 = __errno_location();
    iVar6 = 0x16;
  }
  *piVar3 = iVar6;
  return (void *)0xffffffff;
}

