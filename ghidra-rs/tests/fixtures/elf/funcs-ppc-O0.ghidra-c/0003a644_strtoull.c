
c_ulonglong strtoull(c_char *str,_____0_const_c_char str_end,c_int base)

{
  byte bVar1;
  ulonglong uVar2;
  bool bVar3;
  ulonglong uVar4;
  byte *pbVar5;
  int *piVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  byte *pbVar9;
  ulonglong uVar10;
  byte bVar12;
  ulonglong uVar11;
  ulonglong uVar13;
  
  uVar8 = (ulonglong)(uint)base;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: bool negative@[???]
                       Unresolved local var: u8 * digits@[???]
                       Unresolved local var: c_ulonglong result@[???] */
  if (((uint)base < 0x25) && (base != 1)) {
    pbVar9 = str + -1;
    do {
      do {
        pbVar5 = pbVar9;
        pbVar9 = pbVar5 + 1;
        uVar10 = (ulonglong)*pbVar9;
      } while ((uVar10 - 9 & 0xffffffff) < 5);
    } while (uVar10 == 0x20);
    if (uVar10 == 0x2b) {
      pbVar9 = pbVar5 + 2;
      uVar10 = (ulonglong)*pbVar9;
joined_r0x0003a71c:
      bVar3 = false;
      if (uVar10 != 0x30) goto LAB_0003a6a4;
LAB_0003a720:
      if (uVar8 == 0 && (base & 0xffffffefU) == 0) {
                    /* Unresolved local var: u8 mask@[???] */
        if ((byte)(((byte)(pbVar9[1] + 0xbf) < 0x1a) << 5 | pbVar9[1]) == 0x78) {
          pbVar5 = pbVar9 + 2;
          uVar4 = 0x10;
          if ((9 < (byte)(*pbVar5 - 0x30)) && (5 < (byte)((*pbVar5 & 0xdf) + 0xbf)))
          goto LAB_0003a788;
          goto LAB_0003a7e8;
        }
LAB_0003a788:
        if (base != 0) goto LAB_0003a790;
        uVar4 = 8;
        goto LAB_0003a7e4;
      }
LAB_0003a790:
      uVar4 = uVar8;
      pbVar5 = pbVar9;
LAB_0003a7e8:
      uVar4 = uVar4 & 0x3f;
                    /* Unresolved local var: u8 * current@[???]
                       Unresolved local var: c_ulonglong value@[???] */
      uVar10 = 0;
      uVar8 = 0;
      pbVar9 = pbVar5 + -1;
      do {
        pbVar5 = pbVar9;
        pbVar9 = pbVar5 + 1;
                    /* Unresolved local var: u8 c@[???] */
        bVar1 = *pbVar9;
                    /* Unresolved local var: u8 value@[???] */
        bVar12 = bVar1 - 0x30;
        if (9 < (byte)(bVar1 - 0x30)) {
          if ((byte)(bVar1 + 0xbf) < 0x1a) {
            bVar12 = bVar1 - 0x37;
            goto joined_r0x0003a890;
          }
          if ((byte)(bVar1 + 0x9f) < 0x1a) {
            bVar12 = bVar1 + 0xa9;
            goto joined_r0x0003a890;
          }
LAB_0003a894:
          if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
            *str_end = pbVar9;
          }
          uVar4 = -((uVar8 != 0) + uVar10);
          uVar7 = -uVar8;
          if (!bVar3) {
            uVar4 = uVar10;
            uVar7 = uVar8;
          }
          goto LAB_0003a8e4;
        }
joined_r0x0003a890:
        uVar7 = (ulonglong)bVar12;
        if (uVar4 <= uVar7) goto LAB_0003a894;
                    /* Unresolved local var: struct_{_c_ulonglong,_u1_} ov@[???] */
        uVar2 = (uVar8 & 0xffffffff) * uVar4 >> 0x20;
        uVar13 = (longlong)(int)uVar10 * (longlong)(int)uVar4;
        uVar11 = uVar2 + uVar13;
        if ((uVar10 & 0xffffffff) * uVar4 >> 0x20 != 0 || CARRY8(uVar2,uVar13)) break;
        uVar10 = (longlong)(int)uVar8 * (longlong)(int)uVar4;
                    /* Unresolved local var: struct_{_c_ulonglong,_u1_} ov@[???] */
        uVar8 = uVar10 + uVar7;
        uVar7 = (ulonglong)CARRY8(uVar10,uVar7);
        uVar10 = uVar11 + uVar7;
      } while (!CARRY8(uVar11,uVar7));
      if (str_end != (_____0_const_c_char)0x0) {
        *str_end = pbVar5 + 2;
      }
      piVar6 = __errno_location();
      *piVar6 = 0x22;
      uVar4 = 0xffffffffffffffff;
      uVar7 = 0xffffffffffffffff;
      goto LAB_0003a8e4;
    }
    if (uVar10 != 0x2d) goto joined_r0x0003a71c;
    bVar3 = true;
    pbVar9 = pbVar5 + 2;
    uVar10 = (ulonglong)*pbVar9;
    if (uVar10 == 0x30) goto LAB_0003a720;
LAB_0003a6a4:
    uVar4 = 10;
    if (base != 0) {
      uVar4 = uVar8;
    }
                    /* Unresolved local var: u8 value@[???] */
    uVar8 = uVar10 - 0x30;
    if ((uVar8 & 0xff) < 10) {
LAB_0003a6d8:
      if ((uVar8 & 0xff) < (uVar4 & 0xff)) {
LAB_0003a7e4:
        pbVar5 = pbVar9;
        goto LAB_0003a7e8;
      }
    }
    else {
      if ((uVar10 - 0x41 & 0xff) < 0x1a) {
        uVar8 = uVar10 - 0x37;
        goto LAB_0003a6d8;
      }
      if (((uVar10 - 0x61 & 0xff) < 0x1a) && ((uVar10 - 0x57 & 0xff) < (uVar4 & 0xff)))
      goto LAB_0003a7e4;
    }
    if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
      *str_end = str;
    }
  }
  else {
    if (str_end != (_____0_const_c_char)0x0) {
                    /* Unresolved local var: u8 * * end@[DW_OP_reg4(r4)] */
      *str_end = str;
    }
    piVar6 = __errno_location();
    *piVar6 = 0x16;
  }
  uVar4 = 0;
  uVar7 = 0;
LAB_0003a8e4:
  return CONCAT44((int)uVar4,(int)uVar7);
}

