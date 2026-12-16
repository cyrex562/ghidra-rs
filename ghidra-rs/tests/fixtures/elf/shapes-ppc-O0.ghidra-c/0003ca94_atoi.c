
c_int atoi(c_char *str)

{
  byte bVar1;
  c_char *pcVar2;
  c_int cVar3;
  byte *pbVar4;
  byte *pbVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  iVar6 = 0;
                    /* Unresolved local var: u8 * current@[???] */
  pbVar4 = str + -1;
  while( true ) {
    pbVar5 = pbVar4 + 1;
    uVar7 = (ulonglong)*pbVar5;
    if ((4 < (uVar7 - 9 & 0xffffffff)) && (uVar7 != 0x20)) break;
    iVar6 = iVar6 + 1;
    pbVar4 = pbVar5;
  }
  if (uVar7 == 0x2b) {
    pbVar5 = pbVar4 + 2;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_int value@[???]
                       Unresolved local var: u6 digit@[???]
                       Unresolved local var: u8 c@[???] */
    uVar7 = (ulonglong)*pbVar5;
  }
  else if (uVar7 == 0x2d) {
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_int value@[???]
                       Unresolved local var: u6 digit@[???]
                       Unresolved local var: u8 c@[???] */
    bVar1 = pbVar4[2];
    if (9 < (byte)(bVar1 - 0x30)) {
      return 0;
    }
    uVar7 = 0;
    pcVar2 = str + iVar6;
    while( true ) {
      uVar9 = uVar7 * 10;
      if ((ulonglong)((longlong)(int)uVar7 * 10) >> 0x20 != (longlong)((int)uVar9 >> 0x1f)) {
        return -0x80000000;
      }
      uVar7 = uVar9 - (byte)(bVar1 - 0x30);
      if ((uVar9 & (uVar7 ^ uVar9) & 0xffffffff) >> 0x1f != 0) break;
      bVar1 = pcVar2[2];
      pcVar2 = pcVar2 + 1;
      if (9 < (byte)(bVar1 - 0x30)) {
        return (c_int)uVar7;
      }
    }
    return -0x80000000;
  }
  uVar9 = 0;
  cVar3 = 0;
  while( true ) {
    if (9 < (uVar7 - 0x30 & 0xff)) {
      return cVar3;
    }
    uVar8 = uVar9 * 10;
    if ((ulonglong)((longlong)(int)uVar9 * 10) >> 0x20 != (longlong)((int)uVar8 >> 0x1f)) break;
    uVar9 = uVar8 + (uVar7 - 0x30 & 0xff);
    cVar3 = (c_int)uVar9;
    if (((uVar9 ^ uVar8) & ~uVar8 & 0xffffffff) >> 0x1f != 0) {
      return 0x7fffffff;
    }
    uVar7 = (ulonglong)pbVar5[1];
    pbVar5 = pbVar5 + 1;
  }
  return 0x7fffffff;
}

