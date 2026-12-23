
usize strlen(c_char *s)

{
  usize uVar1;
  c_char *pcVar2;
  usize uVar3;
  
                    /* Unresolved local var: c_char sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar2 = s + -1;
  uVar1 = 0;
  do {
    uVar3 = uVar1;
    pcVar2 = pcVar2 + 1;
    uVar1 = uVar3 + 1;
  } while (*pcVar2 != 0);
  return uVar3;
}

