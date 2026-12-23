
int __init_tp(void *p)

{
  int iVar2;
  undefined8 uVar1;
  long in_r12;
  byte in_xer_so;
  
                    /* Unresolved local var: pthread_t td@[???]
                       Unresolved local var: int r@[???] */
  *(void **)p = p;
  iVar2 = __set_thread_area((long)p + 0x70c8);
  if (iVar2 < 0) {
    iVar2 = -1;
  }
  else {
    if (iVar2 < 1) {
      *(undefined1 *)(in_r12 + 0x23f4c) = 1;
    }
    *(undefined4 *)((long)p + 0x28) = 2;
    iVar2 = (int)in_r12 + 0x23da4;
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      iVar2 = -iVar2;
    }
    *(int *)((long)p + 0x20) = iVar2;
    *(long *)((long)p + 0x98) = in_r12 + 0x23f84;
    *(long *)((long)p + 0x78) = (long)p + 0x78;
    uVar1 = *(undefined8 *)(in_r12 + 0x23f34);
    *(void **)((long)p + 8) = p;
    *(void **)((long)p + 0x10) = p;
    *(undefined8 *)((long)p + 0x18) = uVar1;
    iVar2 = 0;
  }
  return iVar2;
}

