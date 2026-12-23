
/* WARNING: Removing unreachable block (ram,0x000433d4) */

void * __mremap(void *old_addr,size_t old_len,size_t new_len,int flags,...)

{
  int *piVar1;
  void *pvVar2;
  undefined4 in__r7;
  undefined4 in__r8;
  undefined4 in__r9;
  undefined4 in__r10;
  byte in_xer_so;
  undefined4 uStack00000008;
  void *local_80;
  size_t local_7c;
  size_t local_78;
  int local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined2 local_20;
  undefined1 *local_1c;
  void **local_18;
  
                    /* Unresolved local var: void * new_addr@[???]
                       Unresolved local var: va_list ap@[???] */
  local_80 = old_addr;
  local_7c = old_len;
  local_78 = new_len;
  local_74 = flags;
  local_70 = in__r7;
  local_6c = in__r8;
  local_68 = in__r9;
  local_64 = in__r10;
  if (new_len < 0x7fffffff) {
    if ((flags & 2U) != 0) {
      dummy();
      local_18 = &local_80;
      local_1c = (undefined1 *)&uStack00000008;
      local_20 = 0x500;
    }
                    /* Unresolved local var: long r3@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r7@[DW_OP_reg7(r7)] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      old_addr = (void *)-(int)old_addr;
    }
    pvVar2 = (void *)__syscall_ret((unsigned_long)old_addr);
  }
  else {
    piVar1 = __errno_location();
    *piVar1 = 0xc;
    pvVar2 = (void *)0xffffffff;
  }
  return pvVar2;
}

