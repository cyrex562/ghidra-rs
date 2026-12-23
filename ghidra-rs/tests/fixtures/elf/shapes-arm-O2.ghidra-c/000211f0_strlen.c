
usize strlen(c_char *s)

{
  usize uVar1;
  usize uVar2;
  
  uVar1 = 0;
  do {
    uVar2 = uVar1;
                    /* Unresolved local var: c_char sentinel@[???]
                       Unresolved local var: usize i@[DW_OP_reg1(r1)] */
    uVar1 = uVar2 + 1;
  } while (s[uVar2] != 0);
  return uVar2;
}

