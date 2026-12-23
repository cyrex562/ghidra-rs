
void strftimeFunc(long *param_1,int param_2,long *param_3)

{
  bool bVar1;
  int iVar2;
  undefined1 auVar3 [16];
  undefined8 uVar4;
  undefined8 uVar5;
  int iVar6;
  long lVar7;
  char *pcVar8;
  int iVar9;
  uint uVar10;
  ulong uVar11;
  int iVar12;
  long lVar13;
  ulong uVar14;
  ulong uVar15;
  double dVar16;
  undefined8 local_d0;
  long local_c8;
  uint local_c0;
  undefined4 local_bc;
  uint local_b8;
  undefined2 local_b4;
  long local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  double local_90;
  undefined1 local_88 [2];
  char local_86;
  char cStack_85;
  char local_84;
  undefined3 uStack_83;
  
  if (param_2 == 0) {
    return;
  }
  lVar7 = *param_3;
  if (lVar7 == 0) {
    return;
  }
  if ((((*(ushort *)(lVar7 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar7 + 10) == '\x01')) {
    lVar7 = *(long *)(lVar7 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar7 + 8) & 1) != 0) {
      return;
    }
    lVar7 = valueToText(lVar7,1);
  }
  if (lVar7 == 0) {
    return;
  }
  iVar6 = isDate(param_1,param_2 + -1,param_3 + 1,&local_b0);
  uVar4 = _local_88;
  if (iVar6 != 0) {
    return;
  }
  local_d0 = 0;
  local_c8 = 0;
  local_c0 = 0;
  local_b4 = 0;
  local_bc = *(undefined4 *)(*(long *)(*param_1 + 0x28) + 0x88);
  local_b8 = 0;
  bVar1 = local_88[0] != '\0';
  if (bVar1) goto LAB_010f17d4;
  if (local_86 == '\0') {
    iVar12 = 1;
    iVar6 = 2000;
    iVar9 = 1;
LAB_010f17b8:
    if (local_88[1] == '\0') {
      iVar2 = iVar12 + 0xc;
      if (2 < iVar12) {
        iVar2 = iVar12;
      }
      iVar6 = iVar6 - (uint)(iVar12 < 3);
      _local_88 = CONCAT71(stack0xffffffffffffff79,1);
      uVar5 = _local_88;
      cStack_85 = SUB81(uVar4,3);
      local_b0 = (long)(((double)(int)(((iVar6 * -0x147b >> 0x13) - (iVar6 * -0x147b >> 0x1f)) +
                                       ((iVar6 * 0x147b >> 0x15) - (iVar6 * 0x147b >> 0x1f)) +
                                       (iVar2 * 0x4ab51 + 0x4ab51) / 10000 + iVar9 +
                                       (iVar6 * 0x8ead + 0xa445afcU) / 100 + 2) + -1524.5) *
                       86400000.0);
      bVar1 = cStack_85 != '\0';
      _local_88 = uVar5;
      if (bVar1) {
        local_84 = SUB81(uVar4,4);
        local_b0 = (long)(local_90 * 1000.0) +
                   (long)local_a0._4_4_ * 3600000 + (long)(int)uStack_98 * 60000 + local_b0;
        bVar1 = local_84 != '\0';
        if (bVar1) {
          uStack_83 = SUB83(uVar4,5);
          _local_88 = (uint5)(ushort)SUB82(uVar5,0);
          local_b0 = local_b0 + (long)uStack_98._4_4_ * -60000;
        }
      }
      goto LAB_010f17d4;
    }
  }
  else if (0xffffc686 < (int)uStack_a8 - 10000U) {
    iVar6 = (int)uStack_a8;
    iVar12 = uStack_a8._4_4_;
    iVar9 = (int)local_a0;
    goto LAB_010f17b8;
  }
  uStack_98 = 0;
  local_a0 = 0;
  local_90 = 0.0;
  uStack_a8 = 0;
  local_b0 = 0;
  _local_88 = 0x1000000000000;
LAB_010f17d4:
  computeYMD_HMS(&local_b0);
  uVar15 = 0;
  uVar14 = 0;
LAB_010f1854:
  for (; *(char *)(lVar7 + uVar14) != '%'; uVar14 = uVar14 + 1) {
    if (*(char *)(lVar7 + uVar14) == '\0') {
      if (uVar15 <= uVar14 && uVar14 - uVar15 != 0) {
        uVar11 = (ulong)local_b8;
        iVar6 = (int)(uVar14 - uVar15);
        if (local_b8 + iVar6 < local_c0) {
          if (iVar6 != 0) {
            local_b8 = local_b8 + iVar6;
            memcpyFast((____u8)(local_c8 + uVar11),(____const_u8)(lVar7 + uVar15),(long)iVar6);
          }
        }
        else {
          enlargeAndAppend(&local_d0,lVar7 + uVar15);
        }
      }
      sqlite3ResultStrAccum(param_1,&local_d0);
      return;
    }
  }
  if (uVar15 <= uVar14 && uVar14 - uVar15 != 0) {
    uVar11 = (ulong)local_b8;
    iVar6 = (int)(uVar14 - uVar15);
    if (local_b8 + iVar6 < local_c0) {
      if (iVar6 != 0) {
        local_b8 = local_b8 + iVar6;
        memcpyFast((____u8)(local_c8 + uVar11),(____const_u8)(lVar7 + uVar15),(long)iVar6);
      }
    }
    else {
      enlargeAndAppend(&local_d0,lVar7 + uVar15);
    }
  }
  lVar13 = local_b0;
  uVar10 = (uint)*(byte *)(lVar7 + uVar14 + 1);
  if (0x52 < uVar10 - 0x25) {
switchD_010f18d8_caseD_26:
    sqlite3_str_reset(&local_d0);
    return;
  }
  uVar15 = uVar14 + 2;
  switch(uVar10) {
  case 0x25:
    if ((ulong)local_b8 + 1 < (ulong)local_c0) {
      iVar6 = 1;
    }
    else {
      iVar6 = sqlite3StrAccumEnlarge(&local_d0,1);
      if (iVar6 < 1) goto LAB_010f1bfc;
    }
    uVar10 = iVar6 + 1;
    do {
      uVar11 = (ulong)local_b8;
      uVar10 = uVar10 - 1;
      local_b8 = local_b8 + 1;
      *(undefined1 *)(local_c8 + uVar11) = 0x25;
    } while (1 < uVar10);
    goto LAB_010f1bfc;
  default:
    goto switchD_010f18d8_caseD_26;
  case 0x48:
    iVar6 = local_a0._4_4_;
    break;
  case 0x4a:
    pcVar8 = "%.16g";
    dVar16 = (double)local_b0 / 86400000.0;
    goto LAB_010f1a68;
  case 0x4d:
    iVar6 = (int)uStack_98;
    break;
  case 0x53:
    iVar6 = (int)local_90;
    break;
  case 0x57:
  case 0x6a:
    if (local_86 == '\0') {
      iVar6 = 2000;
      if (local_88[1] == '\0') goto LAB_010f1abc;
LAB_010f191c:
      lVar13 = 0;
    }
    else {
      if (((int)uStack_a8 - 10000U < 0xffffc687) || (iVar6 = (int)uStack_a8, local_88[1] != '\0'))
      goto LAB_010f191c;
LAB_010f1abc:
      iVar6 = iVar6 + -1;
      lVar13 = (long)(((double)(((iVar6 * -0x147b >> 0x13) - (iVar6 * -0x147b >> 0x1f)) +
                                ((iVar6 * 0x147b >> 0x15) - (iVar6 * 0x147b >> 0x1f)) +
                                (iVar6 * 0x8ead + 0xa445afcU) / 100 + 0x1af) + -1524.5) * 86400000.0
                     );
      if ((cStack_85 != '\0') &&
         (lVar13 = (long)(local_90 * 1000.0) +
                   (long)local_a0._4_4_ * 3600000 + (long)(int)uStack_98 * 60000 + lVar13,
         local_84 != '\0')) {
        lVar13 = lVar13 + (long)uStack_98._4_4_ * -60000;
      }
    }
    auVar3 = SEXT816((local_b0 + 43200000) - lVar13) * SEXT816(0x636ba875fd33dc87);
    iVar6 = (int)(auVar3._8_8_ >> 0x19) - (auVar3._12_4_ >> 0x1f);
    if (uVar10 != 0x57) {
      sqlite3_str_appendf(&local_d0,&DAT_01003e36,iVar6 + 1);
      uVar14 = uVar14 + 2;
      goto LAB_010f1854;
    }
    lVar13 = (local_b0 + 43200000) / 86400000;
    auVar3 = SEXT816(lVar13) * SEXT816(0x4924924924924925);
    iVar6 = (iVar6 + (((int)(auVar3._8_8_ >> 1) - (auVar3._12_4_ >> 0x1f)) * 7 - (int)lVar13) + 7) /
            7;
    break;
  case 0x59:
    sqlite3_str_appendf(&local_d0,&DAT_01003e31,uStack_a8 & 0xffffffff);
    uVar14 = uVar14 + 2;
    goto LAB_010f1854;
  case 100:
    iVar6 = (int)local_a0;
    break;
  case 0x66:
    pcVar8 = "%06.3f";
    dVar16 = 59.999;
    if (local_90 <= 59.999) {
      dVar16 = local_90;
    }
LAB_010f1a68:
    sqlite3_str_appendf(dVar16,&local_d0,pcVar8);
    goto LAB_010f1bfc;
  case 0x6d:
    iVar6 = uStack_a8._4_4_;
    break;
  case 0x73:
    goto switchD_010f18d8_caseD_73;
  case 0x77:
    if ((ulong)local_b8 + 1 < (ulong)local_c0) {
      iVar6 = 1;
    }
    else {
      iVar6 = sqlite3StrAccumEnlarge(&local_d0,1);
      if (iVar6 < 1) goto LAB_010f1bfc;
    }
    lVar13 = (lVar13 + 0x7b98a00) / 86400000;
    auVar3 = SEXT816(lVar13) * SEXT816(0x4924924924924925);
    uVar10 = iVar6 + 1;
    do {
      uVar11 = (ulong)local_b8;
      uVar10 = uVar10 - 1;
      local_b8 = local_b8 + 1;
      *(char *)(local_c8 + uVar11) =
           (char)lVar13 + ((char)(auVar3._8_8_ >> 1) - (auVar3[0xf] >> 7)) * -7 + '0';
    } while (1 < uVar10);
LAB_010f1bfc:
    uVar14 = uVar14 + 2;
    goto LAB_010f1854;
  }
  sqlite3_str_appendf(&local_d0,&DAT_01003e63,iVar6);
  uVar14 = uVar14 + 2;
  goto LAB_010f1854;
switchD_010f18d8_caseD_73:
  sqlite3_str_appendf(&local_d0,"%lld",local_b0 / 1000 + -0x3118a36940);
  uVar14 = uVar14 + 2;
  goto LAB_010f1854;
}

