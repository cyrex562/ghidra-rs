
int str_hash(char *s)

{
  uint uVar1;
  byte bVar2;
  
                    /* Unresolved local var: uint h@[???] */
  bVar2 = *s;
  if (bVar2 == 0) {
    uVar1 = 0x1505;
  }
  else {
    uVar1 = 0x1505;
    do {
      s = s + 1;
      uVar1 = (uint)bVar2 + uVar1 * 0x21;
      bVar2 = *s;
    } while (bVar2 != 0);
    uVar1 = uVar1 & 0x7fffffff;
  }
  return uVar1;
}

