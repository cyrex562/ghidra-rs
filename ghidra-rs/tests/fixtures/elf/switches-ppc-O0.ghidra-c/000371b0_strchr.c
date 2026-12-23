
____0_c_char strchr(c_char *str,c_int value)

{
  c_char *pcVar1;
  byte *pbVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: u8 * str_u8@[???]
                       Unresolved local var: usize len@[???] */
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar1 = str + -1;
  uVar3 = 0;
  do {
    uVar4 = uVar3;
    pcVar1 = pcVar1 + 1;
    uVar3 = uVar4 + 1;
  } while (*pcVar1 != 0);
  uVar3 = uVar4;
  if (value == 0) {
LAB_0003721c:
    return str + (int)uVar3;
  }
  if ((uVar4 & 0xffffffff) != 0) {
                    /* Unresolved local var: u8 c@[???]
                       Unresolved local var: usize j@[???] */
    pbVar2 = str + -1;
    uVar3 = 0;
    do {
      pbVar2 = pbVar2 + 1;
      if ((uint)*pbVar2 == (value & 0xffU)) goto LAB_0003721c;
      uVar3 = uVar3 + 1;
      uVar4 = uVar4 - 1;
    } while (uVar4 != 0);
  }
  return (____0_c_char)0x0;
}

