
____0_c_char index(c_char *str,c_int value)

{
  ulonglong uVar1;
  c_char *pcVar2;
  byte *pbVar3;
  int iVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar2 = str + -1;
  uVar1 = 0;
  do {
    uVar5 = uVar1;
    pcVar2 = pcVar2 + 1;
    uVar1 = uVar5 + 1;
  } while (*pcVar2 != 0);
  if ((uVar5 & 0xffffffff) != 0) {
                    /* Unresolved local var: u8 c@[???]
                       Unresolved local var: usize j@[???] */
    pbVar3 = str + -1;
    iVar4 = 0;
    do {
      pbVar3 = pbVar3 + 1;
      if ((uint)*pbVar3 == (value & 0xffU)) {
        return str + iVar4;
      }
      iVar4 = iVar4 + 1;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
  }
  return (____0_c_char)0x0;
}

