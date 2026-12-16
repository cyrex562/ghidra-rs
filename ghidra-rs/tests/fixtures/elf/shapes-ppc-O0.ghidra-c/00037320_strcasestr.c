
____0_c_char strcasestr(c_char *haystack,c_char *needle)

{
  uint uVar1;
  uint uVar2;
  uint *puVar3;
  int iVar4;
  uint uVar5;
  c_char *pcVar6;
  byte *pbVar7;
  byte *pbVar8;
  longlong lVar9;
  uint uVar10;
  uint uStack_418;
  uint local_414 [261];
  
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar6 = haystack + -1;
  uVar1 = 0;
  do {
    uVar2 = uVar1;
    pcVar6 = pcVar6 + 1;
    uVar1 = uVar2 + 1;
  } while (*pcVar6 != 0);
                    /* Unresolved local var: usize i@[???] */
  pcVar6 = needle + -1;
  uVar1 = 0;
  do {
    uVar5 = uVar1;
    pcVar6 = pcVar6 + 1;
    uVar1 = uVar5 + 1;
  } while (*pcVar6 != 0);
                    /* Unresolved local var: usize i@[???] */
  if (uVar5 <= uVar2) {
    if (uVar5 == 0) {
      uVar1 = 0;
LAB_00037404:
      return haystack + uVar1;
    }
    if ((uVar2 < 0x34) || (uVar5 < 5)) {
                    /* Unresolved local var: usize i@[???] */
      uVar1 = 0;
      do {
        pbVar7 = haystack + (uVar1 - 1);
        pbVar8 = needle + -1;
        uVar10 = uVar5;
        while( true ) {
          pbVar7 = pbVar7 + 1;
                    /* Unresolved local var: u8 a_c@[???] */
          pbVar8 = pbVar8 + 1;
                    /* Unresolved local var: u8 mask@[???] */
          if ((byte)(((byte)(*pbVar7 + 0xbf) < 0x1a) << 5 | *pbVar7) !=
              (byte)(((byte)(*pbVar8 + 0xbf) < 0x1a) << 5 | *pbVar8)) break;
          uVar10 = uVar10 - 1;
          if (uVar10 == 0) goto LAB_00037404;
        }
        uVar1 = uVar1 + 1;
      } while (uVar1 != (uVar2 + 1) - uVar5);
    }
    else {
                    /* Unresolved local var: usize i@[???] */
      puVar3 = &uStack_418;
      lVar9 = 0x100;
      do {
        puVar3 = puVar3 + 1;
        *puVar3 = uVar5;
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
      iVar4 = uVar5 - 1;
      pbVar7 = needle + -1;
      uVar1 = uVar5;
      do {
        uVar1 = uVar1 - 1;
        pbVar7 = pbVar7 + 1;
                    /* Unresolved local var: u8 mask@[???] */
        local_414[(uint)((*pbVar7 - 0x41 & 0xff) < 0x1a) << 5 | (uint)*pbVar7] = uVar1;
        iVar4 = iVar4 + -1;
      } while (iVar4 != 0);
      uVar1 = 0;
      do {
        pbVar7 = haystack + (uVar1 - 1);
        pbVar8 = needle + -1;
        uVar10 = uVar5;
        while( true ) {
          pbVar7 = pbVar7 + 1;
                    /* Unresolved local var: u8 a_c@[???] */
          pbVar8 = pbVar8 + 1;
                    /* Unresolved local var: u8 mask@[???] */
          if ((byte)(((byte)(*pbVar7 + 0xbf) < 0x1a) << 5 | *pbVar7) !=
              (byte)(((byte)(*pbVar8 + 0xbf) < 0x1a) << 5 | *pbVar8)) break;
          uVar10 = uVar10 - 1;
          if (uVar10 == 0) goto LAB_00037404;
        }
                    /* Unresolved local var: u8 mask@[???] */
        uVar1 = local_414[(uint)((haystack[uVar5 + uVar1 + -1] - 0x41 & 0xff) < 0x1a) << 5 |
                          (uint)haystack[uVar5 + uVar1 + -1]] + uVar1;
      } while (uVar1 <= uVar2 - uVar5);
    }
  }
  return (____0_c_char)0x0;
}

