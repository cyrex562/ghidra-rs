
int str_hash(char *s)

{
  byte bVar1;
  uint uVar2;
  
  bVar1 = *s;
  uVar2 = 0x1505;
  if (bVar1 == 0) {
    return 0x1505;
  }
  do {
    s = s + 1;
    uVar2 = uVar2 * 0x21 + (uint)bVar1;
    bVar1 = *s;
  } while (bVar1 != 0);
  return uVar2 & 0x7fffffff;
}

