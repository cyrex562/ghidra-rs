
____0_c_char strpbrk(c_char *haystack,c_char *needle)

{
  int iVar1;
  int iVar2;
  ulonglong uVar3;
  c_char *pcVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar4 = haystack + -1;
  iVar1 = 0;
  do {
    iVar2 = iVar1;
    pcVar4 = pcVar4 + 1;
    iVar1 = iVar2 + 1;
  } while (*pcVar4 != 0);
                    /* Unresolved local var: usize i@[???] */
  pcVar4 = needle + -1;
  uVar5 = 0;
  do {
    uVar3 = uVar5;
    pcVar4 = pcVar4 + 1;
    uVar5 = uVar3 + 1;
  } while (*pcVar4 != 0);
  if ((iVar2 != 0) && ((uVar3 & 0xffffffff) != 0)) {
                    /* Unresolved local var: usize i@[???] */
    iVar1 = 0;
    do {
      uVar5 = uVar3;
      pcVar4 = needle + -1;
      do {
        pcVar4 = pcVar4 + 1;
                    /* Unresolved local var: u8 value@[???] */
        if (haystack[iVar1] == *pcVar4) {
          return haystack + iVar1;
        }
        uVar5 = uVar5 - 1;
      } while (uVar5 != 0);
      iVar1 = iVar1 + 1;
    } while (iVar1 != iVar2);
  }
  return (____0_c_char)0x0;
}

