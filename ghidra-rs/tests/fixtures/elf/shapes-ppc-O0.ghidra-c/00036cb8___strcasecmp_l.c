
c_int __strcasecmp_l(c_char *a,c_char *b)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  byte *pbVar4;
  byte bVar5;
  longlong lVar6;
  
                    /* Unresolved local var: usize i@[???] */
  if (a == b) {
    return 0;
  }
  pbVar3 = a + -1;
  pbVar4 = b + -1;
  lVar6 = -1;
  while( true ) {
    pbVar3 = pbVar3 + 1;
    bVar1 = *pbVar3;
    pbVar4 = pbVar4 + 1;
                    /* Unresolved local var: u8 mask@[???] */
    bVar5 = ((byte)(bVar1 + 0xbf) < 0x1a) << 5 | bVar1;
    bVar2 = ((byte)(*pbVar4 + 0xbf) < 0x1a) << 5 | *pbVar4;
    if ((bVar1 == 0) || (bVar5 != bVar2)) break;
    lVar6 = lVar6 + -1;
    if (lVar6 == 0) {
      return 0;
    }
  }
  if (bVar5 == bVar2) {
    return 0;
  }
  if (bVar5 < bVar2) {
    return -1;
  }
  return 1;
}

