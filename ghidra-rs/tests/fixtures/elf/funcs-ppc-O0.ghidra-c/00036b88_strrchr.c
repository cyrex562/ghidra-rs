
____0_c_char strrchr(c_char *str,c_int value)

{
  byte *pbVar1;
  int iVar2;
  int iVar3;
  c_char *pcVar4;
  int iVar5;
  c_char *pcVar6;
  
                    /* Unresolved local var: u8 * str_u8@[???] */
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar4 = str + -1;
  iVar3 = 0;
  do {
    iVar2 = iVar3;
    pcVar4 = pcVar4 + 1;
    iVar3 = iVar2 + 1;
  } while (*pcVar4 != 0);
                    /* Unresolved local var: usize i@[???] */
  iVar5 = iVar2 + 2;
  pcVar6 = str + iVar2 + 1;
  pcVar4 = (c_char *)0x0;
  do {
    iVar2 = iVar3;
    iVar5 = iVar5 + -1;
    if (iVar5 == 0) {
      iVar3 = 0;
      if (iVar2 == 0) {
        return (____0_c_char)0x0;
      }
      goto LAB_00036bec;
    }
    pbVar1 = pcVar6 + -1;
    pcVar6 = pcVar6 + -1;
    iVar3 = iVar2 + -1;
  } while ((uint)*pbVar1 != (value & 0xffU));
  if (iVar2 != 0) {
LAB_00036bec:
    pcVar4 = str + iVar3;
  }
  return pcVar4;
}

