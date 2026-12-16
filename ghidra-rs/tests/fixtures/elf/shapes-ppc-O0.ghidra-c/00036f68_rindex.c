
____0_c_char rindex(c_char *str,c_int value)

{
  byte *pbVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  c_char *pcVar5;
  int iVar6;
  c_char *pcVar7;
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar5 = str + -1;
  iVar2 = 0;
  do {
    iVar4 = iVar2;
    pcVar5 = pcVar5 + 1;
    iVar2 = iVar4 + 1;
  } while (*pcVar5 != 0);
  pcVar7 = str + iVar4;
  iVar6 = iVar4 + 1;
  pcVar5 = (c_char *)0x0;
  iVar2 = iVar4;
  do {
    iVar3 = iVar2;
                    /* Unresolved local var: usize i@[???] */
    iVar4 = iVar4 + -1;
    iVar6 = iVar6 + -1;
    if (iVar6 == 0) {
      iVar4 = 0;
      if (iVar3 == 0) {
        return (____0_c_char)0x0;
      }
      goto LAB_00036fe4;
    }
    pbVar1 = pcVar7 + -1;
    pcVar7 = pcVar7 + -1;
    iVar2 = iVar3 + -1;
  } while ((uint)*pbVar1 != (value & 0xffU));
  if (iVar3 != 0) {
LAB_00036fe4:
    pcVar5 = str + iVar4;
  }
  return pcVar5;
}

