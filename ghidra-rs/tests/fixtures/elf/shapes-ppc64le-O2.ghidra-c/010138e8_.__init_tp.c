
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int ___init_tp(void *p)

{
  undefined8 uVar1;
  int iVar2;
  undefined4 uVar3;
  byte in_xer_so;
  
                    /* local function entry for global function __init_tp at {@address 010138e0} */
  *(void **)p = p;
  iVar2 = __set_thread_area((long)p + 0x70c8);
  if (iVar2 < 0) {
    iVar2 = -1;
  }
  else {
    if (iVar2 < 1) {
      DAT_01030930 = 1;
    }
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???] */
    *(undefined4 *)((long)p + 0x28) = 2;
    uVar3 = 0x1030788;
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      uVar3 = 0xfefcf878;
    }
    *(undefined4 *)((long)p + 0x20) = uVar3;
    *(undefined8 *)((long)p + 0x98) = 0x1030968;
    *(long *)((long)p + 0x78) = (long)p + 0x78;
    uVar1 = _DAT_01030918;
    *(void **)((long)p + 8) = p;
    *(void **)((long)p + 0x10) = p;
    *(undefined8 *)((long)p + 0x18) = uVar1;
    iVar2 = 0;
  }
  return iVar2;
}

