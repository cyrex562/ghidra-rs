
int str_hash(char *s)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: uint h@[???] */
  uVar1 = (uint)(byte)*s;
  if (*s == 0) {
    return 0x1505;
  }
  uVar2 = 0x1505;
  do {
    s = s + 1;
    uVar2 = uVar2 * 0x21 + uVar1;
    uVar1 = (uint)(byte)*s;
  } while (uVar1 != 0);
  return uVar2 & 0x7fffffff;
}

