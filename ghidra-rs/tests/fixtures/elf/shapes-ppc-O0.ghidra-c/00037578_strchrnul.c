
c_char * strchrnul(c_char *str,c_int value)

{
  c_char *pcVar1;
  byte *pbVar2;
  ulonglong uVar3;
  int iVar4;
  ulonglong uVar5;
  
                    /* Unresolved local var: u8 * str_u8@[???]
                       Unresolved local var: usize len@[???] */
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar1 = str + -1;
  uVar5 = 0;
  do {
    uVar3 = uVar5;
    pcVar1 = pcVar1 + 1;
    uVar5 = uVar3 + 1;
  } while (*pcVar1 != 0);
  if (value != 0) {
    if ((uVar3 & 0xffffffff) == 0) {
      return str;
    }
                    /* Unresolved local var: u8 c@[???]
                       Unresolved local var: usize j@[???] */
    pbVar2 = str + -1;
    iVar4 = 0;
    uVar5 = uVar3;
    do {
      pbVar2 = pbVar2 + 1;
      if ((uint)*pbVar2 == (value & 0xffU)) {
        return str + iVar4;
      }
      iVar4 = iVar4 + 1;
      uVar5 = uVar5 - 1;
    } while (uVar5 != 0);
  }
  return str + (int)uVar3;
}

