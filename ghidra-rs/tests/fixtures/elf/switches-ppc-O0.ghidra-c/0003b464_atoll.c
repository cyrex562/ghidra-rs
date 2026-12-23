
c_longlong atoll(c_char *str)

{
  byte bVar1;
  c_char *pcVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  byte *pbVar7;
  byte *pbVar8;
  int iVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  iVar9 = 0;
                    /* Unresolved local var: u8 * current@[???] */
  pbVar7 = str + -1;
  while( true ) {
    pbVar8 = pbVar7 + 1;
    uVar5 = (ulonglong)*pbVar8;
    if ((4 < (uVar5 - 9 & 0xffffffff)) && (uVar5 != 0x20)) break;
    iVar9 = iVar9 + 1;
    pbVar7 = pbVar8;
  }
  if (uVar5 == 0x2b) {
    pbVar8 = pbVar7 + 2;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_longlong value@[???]
                       Unresolved local var: u6 digit@[???]
                       Unresolved local var: u8 c@[???] */
    uVar5 = (ulonglong)*pbVar8;
  }
  else if (uVar5 == 0x2d) {
                    /* Unresolved local var: c_longlong value@[???]
                       Unresolved local var: u6 digit@[???]
                       Unresolved local var: u8 c@[???] */
    bVar1 = pbVar7[2];
    uVar4 = 0;
    uVar6 = 0;
    if ((byte)(bVar1 - 0x30) < 10) {
      uVar5 = 0;
      uVar10 = 0;
      pcVar2 = str + iVar9;
      while( true ) {
        uVar4 = (uVar10 & 0xffffffff) * 10 >> 0x20;
        uVar11 = uVar5 * 10 + uVar4;
        lVar3 = ((ulonglong)((longlong)(int)uVar5 * 10) >> 0x20) +
                (ulonglong)CARRY8(uVar5 * 10,uVar4);
        uVar4 = 0x80000000;
        uVar6 = 0;
        if (lVar3 != (int)(uint)uVar11 >> 0x1f || (int)((uint)lVar3 ^ (uint)uVar11) < 0) break;
        uVar5 = uVar10 * 10;
        uVar10 = uVar5 - (byte)(bVar1 - 0x30);
        uVar5 = uVar11 - (uVar5 < (byte)(bVar1 - 0x30));
        uVar4 = 0x80000000;
        uVar6 = 0;
        if (((longlong)(uVar11 & (uVar11 ^ uVar5)) < 0) ||
           (bVar1 = pcVar2[2], uVar4 = uVar5, uVar6 = uVar10, pcVar2 = pcVar2 + 1,
           9 < (byte)(bVar1 - 0x30))) break;
      }
    }
    goto LAB_0003b570;
  }
  uVar5 = uVar5 - 0x30;
  uVar4 = 0;
  uVar6 = 0;
  if ((uVar5 & 0xff) < 10) {
    uVar6 = 0;
    do {
      uVar10 = (uVar6 & 0xffffffff) * 10 >> 0x20;
      uVar11 = uVar4 * 10 + uVar10;
      lVar3 = ((ulonglong)((longlong)(int)uVar4 * 10) >> 0x20) +
              (ulonglong)CARRY8(uVar4 * 10,uVar10);
      if (lVar3 != (int)(uint)uVar11 >> 0x1f || (int)((uint)lVar3 ^ (uint)uVar11) < 0) {
        return 0x7fffffffffffffff;
      }
      uVar4 = uVar6 * 10;
      uVar6 = uVar4 + (uVar5 & 0xff);
      uVar4 = uVar11 + CARRY8(uVar4,uVar5 & 0xff);
      if ((longlong)((uVar11 ^ uVar4) & ~uVar11) < 0) {
        return 0x7fffffffffffffff;
      }
      pbVar7 = pbVar8 + 1;
      pbVar8 = pbVar8 + 1;
      uVar5 = (ulonglong)*pbVar7 - 0x30;
    } while ((uVar5 & 0xff) < 10);
  }
LAB_0003b570:
  return CONCAT44((int)uVar4,(int)uVar6);
}

