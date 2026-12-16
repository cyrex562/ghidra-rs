
____c_char strsep(____0_c_char *maybe_str,c_char *values)

{
  ____0_c_char pcVar1;
  int iVar2;
  ulonglong uVar3;
  int iVar4;
  ____0_c_char pcVar5;
  c_char *pcVar6;
  ulonglong uVar7;
  
  pcVar1 = *maybe_str;
  if (pcVar1 != (____0_c_char)0x0) {
                    /* Unresolved local var: usize found@[???]
                       Unresolved local var: usize i@[???] */
    pcVar6 = values + -1;
    uVar7 = 0;
    do {
      uVar3 = uVar7;
      pcVar6 = pcVar6 + 1;
      uVar7 = uVar3 + 1;
    } while (*pcVar6 != 0);
                    /* Unresolved local var: usize i@[???] */
    pcVar5 = pcVar1 + -1;
    iVar2 = 0;
    do {
      iVar4 = iVar2;
      pcVar5 = pcVar5 + 1;
      iVar2 = iVar4 + 1;
    } while (*pcVar5 != 0);
    pcVar5 = (____0_c_char)0x0;
    if (((uVar3 & 0xffffffff) != 0) && (iVar4 != 0)) {
                    /* Unresolved local var: usize i@[???] */
      iVar2 = 0;
      do {
        uVar7 = uVar3;
        pcVar6 = values + -1;
        do {
          pcVar6 = pcVar6 + 1;
                    /* Unresolved local var: u8 value@[???] */
          if (pcVar1[iVar2] == *pcVar6) {
            pcVar1[iVar2] = 0;
            pcVar5 = pcVar1 + iVar2 + 1;
            goto LAB_00035f64;
          }
          uVar7 = uVar7 - 1;
        } while (uVar7 != 0);
        iVar2 = iVar2 + 1;
        pcVar5 = (____0_c_char)0x0;
      } while (iVar2 != iVar4);
    }
LAB_00035f64:
    *maybe_str = pcVar5;
  }
  return pcVar1;
}

