
c_long strtol(c_char *str,_____0_const_c_char str_end,c_int base)

{
  byte bVar1;
  bool bVar2;
  byte *pbVar3;
  int *piVar4;
  c_long cVar5;
  ulonglong uVar6;
  int iVar7;
  byte *pbVar8;
  ulonglong uVar9;
  byte bVar10;
  ulonglong uVar11;
  
  uVar6 = (ulonglong)(uint)base;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: bool negative@[???]
                       Unresolved local var: u8 * digits@[???] */
  if ((0x24 < (uint)base) || (base == 1)) {
    if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
      *str_end = str;
    }
    piVar4 = __errno_location();
    *piVar4 = 0x16;
    return 0;
  }
  pbVar8 = str + -1;
  do {
    do {
      pbVar3 = pbVar8;
      pbVar8 = pbVar3 + 1;
      uVar11 = (ulonglong)*pbVar8;
    } while ((uVar11 - 9 & 0xffffffff) < 5);
  } while (uVar11 == 0x20);
  if (uVar11 == 0x2b) {
    pbVar8 = pbVar3 + 2;
    uVar11 = (ulonglong)*pbVar8;
joined_r0x0003c50c:
    bVar2 = false;
    if (uVar11 != 0x30) goto LAB_0003c488;
LAB_0003c510:
    if (uVar6 == 0 && (base & 0xffffffefU) == 0) {
                    /* Unresolved local var: u8 mask@[???] */
      if ((byte)(((byte)(pbVar8[1] + 0xbf) < 0x1a) << 5 | pbVar8[1]) == 0x78) {
        pbVar3 = pbVar8 + 2;
        uVar9 = 0x10;
        if ((9 < (byte)(*pbVar3 - 0x30)) && (5 < (byte)((*pbVar3 & 0xdf) + 0xbf)))
        goto LAB_0003c578;
        goto LAB_0003c5e0;
      }
LAB_0003c578:
      if (base != 0) goto LAB_0003c580;
      uVar9 = 8;
      goto LAB_0003c5dc;
    }
LAB_0003c580:
    uVar9 = uVar6;
    pbVar3 = pbVar8;
LAB_0003c5e0:
    uVar9 = uVar9 & 0x3f;
    uVar6 = 0;
    iVar7 = (int)uVar9;
    pbVar8 = pbVar3 + -1;
    if (bVar2) {
      do {
        pbVar3 = pbVar8;
        cVar5 = (c_long)uVar6;
        pbVar8 = pbVar3 + 1;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_long value@[???]
                       Unresolved local var: u8 c@[???] */
        bVar1 = *pbVar8;
                    /* Unresolved local var: u8 value@[???] */
        bVar10 = bVar1 - 0x30;
        if (9 < (byte)(bVar1 - 0x30)) {
          if ((byte)(bVar1 + 0xbf) < 0x1a) {
            bVar10 = bVar1 - 0x37;
          }
          else {
            if (0x19 < (byte)(bVar1 + 0x9f)) goto LAB_0003c718;
            bVar10 = bVar1 + 0xa9;
          }
        }
        if (uVar9 <= bVar10) goto LAB_0003c718;
                    /* Unresolved local var: struct_{_c_long,_u1_} ov@[???] */
        uVar11 = (longlong)cVar5 * (longlong)iVar7;
      } while (((ulonglong)((longlong)cVar5 * (longlong)iVar7) >> 0x20 ==
                (longlong)((int)uVar11 >> 0x1f)) &&
              (uVar6 = uVar11 - bVar10, (uVar11 & (uVar6 ^ uVar11) & 0xffffffff) >> 0x1f != 1
                    /* Unresolved local var: struct_{_c_long,_u1_} ov@[???] */));
      if (str_end != (_____0_const_c_char)0x0) {
        *str_end = pbVar3 + 2;
      }
      piVar4 = __errno_location();
      *piVar4 = 0x22;
      cVar5 = -0x80000000;
    }
    else {
      do {
        pbVar3 = pbVar8;
        cVar5 = (c_long)uVar6;
        pbVar8 = pbVar3 + 1;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_long value@[???]
                       Unresolved local var: u8 c@[???] */
        bVar1 = *pbVar8;
                    /* Unresolved local var: u8 value@[???] */
        bVar10 = bVar1 - 0x30;
        if (9 < (byte)(bVar1 - 0x30)) {
          if ((byte)(bVar1 + 0xbf) < 0x1a) {
            bVar10 = bVar1 - 0x37;
          }
          else {
            if (0x19 < (byte)(bVar1 + 0x9f)) {
LAB_0003c718:
              if (str_end == (_____0_const_c_char)0x0) {
                return cVar5;
              }
              *str_end = pbVar8;
              return cVar5;
            }
            bVar10 = bVar1 + 0xa9;
          }
        }
        if (uVar9 <= bVar10) goto LAB_0003c718;
                    /* Unresolved local var: struct_{_c_long,_u1_} ov@[???] */
        uVar11 = (longlong)cVar5 * (longlong)iVar7;
      } while (((ulonglong)((longlong)cVar5 * (longlong)iVar7) >> 0x20 ==
                (longlong)((int)uVar11 >> 0x1f)) &&
              (uVar6 = uVar11 + bVar10, ((uVar6 ^ uVar11) & ~uVar11 & 0xffffffff) >> 0x1f != 1
                    /* Unresolved local var: struct_{_c_long,_u1_} ov@[???] */));
      if (str_end != (_____0_const_c_char)0x0) {
        *str_end = pbVar3 + 2;
      }
      piVar4 = __errno_location();
      *piVar4 = 0x22;
      cVar5 = 0x7fffffff;
    }
  }
  else {
    if (uVar11 != 0x2d) goto joined_r0x0003c50c;
    bVar2 = true;
    pbVar8 = pbVar3 + 2;
    uVar11 = (ulonglong)*pbVar8;
    if (uVar11 == 0x30) goto LAB_0003c510;
LAB_0003c488:
    uVar9 = 10;
    if (base != 0) {
      uVar9 = uVar6;
    }
                    /* Unresolved local var: u8 value@[???] */
    uVar6 = uVar11 - 0x30;
    if ((uVar6 & 0xff) < 10) {
LAB_0003c4bc:
      if ((uVar6 & 0xff) < (uVar9 & 0xff)) {
LAB_0003c5dc:
        pbVar3 = pbVar8;
        goto LAB_0003c5e0;
      }
    }
    else {
      if ((uVar11 - 0x41 & 0xff) < 0x1a) {
        uVar6 = uVar11 - 0x37;
        goto LAB_0003c4bc;
      }
      if (((uVar11 - 0x61 & 0xff) < 0x1a) && ((uVar11 - 0x57 & 0xff) < (uVar9 & 0xff)))
      goto LAB_0003c5dc;
    }
    cVar5 = 0;
    if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
      *str_end = str;
    }
  }
  return cVar5;
}

