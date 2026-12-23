
____0_c_char strndup(c_char *str,usize n)

{
  int iVar1;
  ____u8 puVar2;
  int *piVar3;
  undefined4 in_register_00000020;
  c_char *pcVar4;
  ____u8 puVar5;
  c_char *pcVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
                    /* Unresolved local var: usize len@[???]
                       Unresolved local var: anyopaque * d_opaque@[???]
                       Unresolved local var: c_char * d@[???] */
  if (n == 0) {
    uVar7 = 0;
  }
  else {
    pcVar4 = str + -1;
    uVar7 = 0;
                    /* Unresolved local var: usize i@[???] */
    uVar8 = CONCAT44(in_register_00000020,n);
    do {
      pcVar4 = pcVar4 + 1;
      if (*pcVar4 == 0) goto LAB_00035de8;
      uVar7 = uVar7 + 1;
      uVar8 = uVar8 - 1;
    } while (uVar8 != 0);
    uVar7 = CONCAT44(in_register_00000020,n);
  }
LAB_00035de8:
  iVar1 = (int)uVar7;
                    /* Unresolved local var: u32 size@[???]
                       Unresolved local var: u8 * ptr@[???] */
  puVar2 = alloc(iVar1 + 9,8);
  if (puVar2 == (____u8)0x0) {
    piVar3 = __errno_location();
    *piVar3 = 0xc;
    puVar5 = (____u8)0x0;
  }
  else {
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_reg3(r3)] */
    *(int *)puVar2 = (int)((uVar7 + 1 & 0xffffffff) >> 0x1b);
    *(uint *)(puVar2 + 4) = (uint)((uVar7 + 1 & 0xffffffff) << 5) | 3;
    if ((uVar7 & 0xffffffff) != 0) {
      pcVar4 = str + -1;
      pcVar6 = puVar2 + 7;
      do {
        pcVar4 = pcVar4 + 1;
        pcVar6 = pcVar6 + 1;
        *pcVar6 = *pcVar4;
        uVar7 = uVar7 - 1;
      } while (uVar7 != 0);
    }
    puVar5 = puVar2 + 8;
    puVar2[iVar1 + 8] = 0;
  }
  return puVar5;
}

