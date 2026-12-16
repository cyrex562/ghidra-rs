
c_int strncasecmp(c_char *a,c_char *b,usize max)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  byte *pbVar4;
  undefined4 in_register_00000028;
  byte bVar5;
  longlong lVar6;
  
  lVar6 = CONCAT44(in_register_00000028,max);
                    /* Unresolved local var: usize i@[???] */
  if ((a != b) && (max != 0)) {
    pbVar3 = a + -1;
    pbVar4 = b + -1;
    do {
      pbVar3 = pbVar3 + 1;
      bVar1 = *pbVar3;
      pbVar4 = pbVar4 + 1;
                    /* Unresolved local var: u8 mask@[???] */
      bVar5 = ((byte)(bVar1 + 0xbf) < 0x1a) << 5 | bVar1;
      bVar2 = ((byte)(*pbVar4 + 0xbf) < 0x1a) << 5 | *pbVar4;
      if ((bVar1 == 0) || (bVar5 != bVar2)) {
        if (bVar5 == bVar2) {
          return 0;
        }
        if (bVar5 < bVar2) {
          return -1;
        }
        return 1;
      }
      lVar6 = lVar6 + -1;
    } while (lVar6 != 0);
  }
  return 0;
}

