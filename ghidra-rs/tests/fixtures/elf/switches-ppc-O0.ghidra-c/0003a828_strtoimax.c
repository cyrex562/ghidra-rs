
i64 strtoimax(c_char *str,_____0_const_c_char str_end,c_int base)

{
  byte bVar1;
  ulonglong uVar2;
  bool bVar3;
  ulonglong uVar4;
  byte *pbVar7;
  ulonglong uVar5;
  longlong lVar6;
  int *piVar8;
  ulonglong uVar9;
  int iVar10;
  byte *pbVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  byte bVar15;
  ulonglong uVar14;
  
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: bool negative@[???]
                       Unresolved local var: u6 real_base@[???]
                       Unresolved local var: u8 * digits@[???] */
  if ((0x24 < (uint)base) || (base == 1)) {
    if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
      *str_end = str;
    }
    piVar8 = __errno_location();
    *piVar8 = 0x16;
LAB_0003a8ac:
    uVar13 = 0;
    uVar9 = 0;
    goto LAB_0003a8b4;
  }
  pbVar11 = str + -1;
  do {
    do {
      pbVar7 = pbVar11;
      pbVar11 = pbVar7 + 1;
      uVar13 = (ulonglong)*pbVar11;
    } while ((uVar13 - 9 & 0xffffffff) < 5);
  } while (uVar13 == 0x20);
  if (uVar13 == 0x2b) {
    pbVar11 = pbVar7 + 2;
    uVar13 = (ulonglong)*pbVar11;
joined_r0x0003a8e0:
    bVar3 = false;
    pbVar7 = pbVar11;
    if (uVar13 == 0x30) goto LAB_0003a8e4;
LAB_0003a97c:
    uVar12 = 10;
    if (base != 0) {
      uVar12 = (ulonglong)(uint)base;
    }
                    /* Unresolved local var: u8 value@[???] */
    uVar9 = uVar13 - 0x30;
    if ((uVar9 & 0xff) < 10) {
LAB_0003a9b0:
      if ((uVar12 & 0xff) <= (uVar9 & 0xff)) {
LAB_0003aad8:
        if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
          *str_end = str;
        }
        goto LAB_0003a8ac;
      }
    }
    else {
      if ((uVar13 - 0x41 & 0xff) < 0x1a) {
        uVar9 = uVar13 - 0x37;
        goto LAB_0003a9b0;
      }
      if ((0x19 < (uVar13 - 0x61 & 0xff)) || ((uVar12 & 0xff) <= (uVar13 - 0x57 & 0xff)))
      goto LAB_0003aad8;
    }
LAB_0003a9c4:
    uVar12 = uVar12 & 0x3f;
  }
  else {
    if (uVar13 != 0x2d) goto joined_r0x0003a8e0;
    bVar3 = true;
    pbVar11 = pbVar7 + 2;
    uVar13 = (ulonglong)*pbVar11;
    pbVar7 = pbVar11;
    if (uVar13 != 0x30) goto LAB_0003a97c;
LAB_0003a8e4:
    if ((ulonglong)(uint)base == 0 && (base & 0xffffffefU) == 0) {
                    /* Unresolved local var: u8 mask@[???] */
      if ((byte)(((byte)(pbVar11[1] + 0xbf) < 0x1a) << 5 | pbVar11[1]) == 0x78) {
        pbVar7 = pbVar11 + 2;
        uVar12 = 0x10;
        if (((byte)(*pbVar7 - 0x30) < 10) || ((byte)((*pbVar7 & 0xdf) + 0xbf) < 6))
        goto LAB_0003a9c4;
      }
      if (base == 0) {
        uVar12 = 8;
        pbVar7 = pbVar11;
        goto joined_r0x0003aaf8;
      }
    }
    uVar12 = (ulonglong)(uint)base & 0x3f;
    pbVar7 = pbVar11;
  }
joined_r0x0003aaf8:
  iVar10 = (int)uVar12;
  if (bVar3) {
    uVar13 = 0;
    uVar9 = 0;
    pbVar11 = pbVar7 + -1;
    do {
      pbVar7 = pbVar11;
      pbVar11 = pbVar7 + 1;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: i64 value@[???]
                       Unresolved local var: u8 c@[???] */
      bVar1 = *pbVar11;
                    /* Unresolved local var: u8 value@[???] */
      bVar15 = bVar1 - 0x30;
      if (9 < (byte)(bVar1 - 0x30)) {
        if ((byte)(bVar1 + 0xbf) < 0x1a) {
          bVar15 = bVar1 - 0x37;
        }
        else {
          if (0x19 < (byte)(bVar1 + 0x9f)) goto LAB_0003aba0;
          bVar15 = bVar1 + 0xa9;
        }
      }
      uVar4 = (ulonglong)bVar15;
      if (uVar12 <= uVar4) goto LAB_0003aba0;
      uVar2 = (uVar9 & 0xffffffff) * uVar12 >> 0x20;
      uVar5 = (longlong)(int)uVar13 * (longlong)iVar10;
      uVar14 = uVar5 + uVar2;
      lVar6 = ((ulonglong)((longlong)(int)uVar13 * (longlong)iVar10) >> 0x20) +
              (ulonglong)CARRY8(uVar5,uVar2);
      if (lVar6 != (int)(uint)uVar14 >> 0x1f || (int)((uint)lVar6 ^ (uint)uVar14) < 0) break;
      uVar13 = (longlong)(int)uVar9 * (longlong)iVar10;
      uVar9 = uVar13 - uVar4;
      uVar13 = uVar14 - (uVar13 < uVar4);
    } while (-1 < (longlong)(uVar14 & (uVar14 ^ uVar13)));
    if (str_end != (_____0_const_c_char)0x0) {
      *str_end = pbVar7 + 2;
    }
    piVar8 = __errno_location();
    *piVar8 = 0x22;
    uVar9 = 0;
    uVar13 = 0x80000000;
  }
  else {
    uVar13 = 0;
    uVar9 = 0;
    pbVar11 = pbVar7 + -1;
    do {
      pbVar7 = pbVar11;
      pbVar11 = pbVar7 + 1;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: i64 value@[???]
                       Unresolved local var: u8 c@[???] */
      bVar1 = *pbVar11;
                    /* Unresolved local var: u8 value@[???] */
      bVar15 = bVar1 - 0x30;
      if (9 < (byte)(bVar1 - 0x30)) {
        if ((byte)(bVar1 + 0xbf) < 0x1a) {
          bVar15 = bVar1 - 0x37;
        }
        else {
          if (0x19 < (byte)(bVar1 + 0x9f)) goto LAB_0003aba0;
          bVar15 = bVar1 + 0xa9;
        }
      }
      uVar4 = (ulonglong)bVar15;
      if (uVar12 <= uVar4) goto LAB_0003aba0;
      uVar2 = (uVar9 & 0xffffffff) * uVar12 >> 0x20;
      uVar5 = (longlong)(int)uVar13 * (longlong)iVar10;
      uVar14 = uVar5 + uVar2;
      lVar6 = ((ulonglong)((longlong)(int)uVar13 * (longlong)iVar10) >> 0x20) +
              (ulonglong)CARRY8(uVar5,uVar2);
      if (lVar6 != (int)(uint)uVar14 >> 0x1f || (int)((uint)lVar6 ^ (uint)uVar14) < 0) break;
      uVar13 = (longlong)(int)uVar9 * (longlong)iVar10;
      uVar9 = uVar13 + uVar4;
      uVar13 = uVar14 + CARRY8(uVar13,uVar4);
    } while (-1 < (longlong)((uVar14 ^ uVar13) & ~uVar14));
    if (str_end != (_____0_const_c_char)0x0) {
      *str_end = pbVar7 + 2;
    }
    uVar9 = 0xffffffffffffffff;
    piVar8 = __errno_location();
    uVar13 = 0x7fffffff;
    *piVar8 = 0x22;
  }
LAB_0003a8b4:
  return CONCAT44((int)uVar13,(int)uVar9);
LAB_0003aba0:
  if (str_end != (_____0_const_c_char)0x0) {
    *str_end = pbVar11;
  }
  goto LAB_0003a8b4;
}

