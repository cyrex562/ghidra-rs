
/* WARNING: Type propagation algorithm not settling */

c_ulong strtoul(c_char *str,_____0_const_c_char str_end,c_int base)

{
  byte bVar1;
  bool bVar2;
  byte *pbVar4;
  c_ulong cVar5;
  ulonglong uVar3;
  int *piVar6;
  ulonglong uVar7;
  byte *pbVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  byte bVar11;
  
  uVar7 = (ulonglong)(uint)base;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: bool negative@[???]
                       Unresolved local var: u8 * digits@[???]
                       Unresolved local var: c_ulong result@[???] */
  if ((0x24 < (uint)base) || (base == 1)) {
    if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
      *str_end = str;
    }
    piVar6 = __errno_location();
    *piVar6 = 0x16;
    return 0;
  }
  pbVar8 = str + -1;
  do {
    do {
      pbVar4 = pbVar8;
      pbVar8 = pbVar4 + 1;
      uVar10 = (ulonglong)*pbVar8;
    } while ((uVar10 - 9 & 0xffffffff) < 5);
  } while (uVar10 == 0x20);
  if (uVar10 == 0x2b) {
    pbVar8 = pbVar4 + 2;
    uVar10 = (ulonglong)*pbVar8;
joined_r0x0003a9cc:
    bVar2 = false;
    if (uVar10 == 0x30) goto LAB_0003a9d0;
LAB_0003a958:
    uVar9 = 10;
    if (base != 0) {
      uVar9 = uVar7;
    }
                    /* Unresolved local var: u8 value@[???] */
    uVar7 = uVar10 - 0x30;
    if ((uVar7 & 0xff) < 10) {
LAB_0003a98c:
      if ((uVar9 & 0xff) <= (uVar7 & 0xff)) {
LAB_0003aa80:
        if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
          *str_end = str;
        }
        return 0;
      }
    }
    else {
      if ((uVar10 - 0x41 & 0xff) < 0x1a) {
        uVar7 = uVar10 - 0x37;
        goto LAB_0003a98c;
      }
      if ((0x19 < (uVar10 - 0x61 & 0xff)) || ((uVar9 & 0xff) <= (uVar10 - 0x57 & 0xff)))
      goto LAB_0003aa80;
    }
LAB_0003aa94:
    pbVar4 = pbVar8;
  }
  else {
    if (uVar10 != 0x2d) goto joined_r0x0003a9cc;
    bVar2 = true;
    pbVar8 = pbVar4 + 2;
    uVar10 = (ulonglong)*pbVar8;
    if (uVar10 != 0x30) goto LAB_0003a958;
LAB_0003a9d0:
    if (uVar7 == 0 && (base & 0xffffffefU) == 0) {
                    /* Unresolved local var: u8 mask@[???] */
      if ((byte)(((byte)(pbVar8[1] + 0xbf) < 0x1a) << 5 | pbVar8[1]) == 0x78) {
        pbVar4 = pbVar8 + 2;
        uVar9 = 0x10;
        if (((byte)(*pbVar4 - 0x30) < 10) || ((byte)((*pbVar4 & 0xdf) + 0xbf) < 6))
        goto LAB_0003aa98;
      }
      if (base == 0) {
        uVar9 = 8;
        goto LAB_0003aa94;
      }
    }
    uVar9 = uVar7;
    pbVar4 = pbVar8;
  }
LAB_0003aa98:
  uVar9 = uVar9 & 0x3f;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_ulong value@[???] */
  uVar7 = 0;
  pbVar8 = pbVar4 + -1;
  while( true ) {
    pbVar4 = pbVar8;
    cVar5 = (c_ulong)uVar7;
    pbVar8 = pbVar4 + 1;
                    /* Unresolved local var: u8 c@[???] */
    bVar1 = *pbVar8;
                    /* Unresolved local var: u8 value@[???] */
    bVar11 = bVar1 - 0x30;
    if (9 < (byte)(bVar1 - 0x30)) {
      if ((byte)(bVar1 + 0xbf) < 0x1a) {
        bVar11 = bVar1 - 0x37;
      }
      else {
        if (0x19 < (byte)(bVar1 + 0x9f)) break;
        bVar11 = bVar1 + 0xa9;
      }
    }
    uVar10 = (ulonglong)bVar11;
    if (uVar9 <= uVar10) break;
                    /* Unresolved local var: struct_{_c_ulong,_u1_} ov@[???] */
                    /* Unresolved local var: struct_{_c_ulong,_u1_} ov@[???] */
    if (((uVar7 & 0xffffffff) * uVar9 >> 0x20 != 0) ||
       (uVar3 = (longlong)(int)cVar5 * (longlong)(int)uVar9, uVar7 = uVar3 + uVar10,
       CARRY8(uVar3,uVar10))) {
      if (str_end != (_____0_const_c_char)0x0) {
        *str_end = pbVar4 + 2;
      }
      piVar6 = __errno_location();
      *piVar6 = 0x22;
      return 0xffffffff;
    }
  }
  if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
    *str_end = pbVar8;
  }
  if (bVar2) {
    return -cVar5;
  }
  return cVar5;
}

