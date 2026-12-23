
undefined4
sqlite3ParseUri(c_char *param_1,c_char *param_2,uint *param_3,long *param_4,undefined8 *param_5,
               undefined8 *param_6)

{
  ____u8 puVar1;
  uint uVar2;
  c_char cVar3;
  int iVar4;
  undefined4 uVar5;
  c_int cVar6;
  usize uVar7;
  undefined4 *puVar8;
  undefined8 uVar9;
  usize uVar10;
  ulong uVar11;
  undefined **ppuVar12;
  ulong uVar13;
  char *pcVar14;
  int iVar15;
  ulong uVar16;
  int iVar17;
  c_char *pcVar18;
  ____u8 puVar19;
  long lVar20;
  uint uVar21;
  ulong uVar22;
  c_char *pcVar23;
  long lVar24;
  long lVar25;
  long lVar26;
  long lVar27;
  long lVar28;
  long lVar29;
  long lVar30;
  long lVar31;
  byte bVar33;
  byte bVar34;
  byte bVar35;
  long lVar32;
  byte bVar36;
  long lVar37;
  long lVar38;
  long lVar39;
  long lVar40;
  long lVar41;
  long lVar42;
  long lVar43;
  long lVar44;
  long lVar45;
  long lVar46;
  long lVar47;
  long lVar48;
  long lVar49;
  long lVar50;
  long lVar51;
  long lVar52;
  long lVar53;
  long lVar54;
  long lVar55;
  long lVar56;
  long lVar57;
  byte bVar59;
  undefined8 uVar58;
  byte bVar60;
  byte bVar62;
  byte bVar63;
  undefined8 uVar61;
  byte bVar64;
  byte bVar66;
  byte bVar67;
  undefined8 uVar65;
  uint local_8c;
  uint local_78;
  uint local_74;
  
  local_74 = *param_3;
  if (param_2 == (c_char *)0x0) {
    uVar21 = 0;
  }
  else {
    uVar7 = strlen(param_2);
    uVar21 = (uint)uVar7 & 0x3fffffff;
  }
  if ((((local_74 & 0x40) == 0 && DAT_0111854e == '\0') || (uVar21 < 5)) ||
     (*(int *)param_2 != 0x656c6966 || param_2[4] != 0x3a)) {
    iVar4 = sqlite3_initialize();
    if (iVar4 != 0) {
      return 7;
    }
    puVar8 = (undefined4 *)sqlite3Malloc(uVar21 + 8);
    if (puVar8 == (undefined4 *)0x0) {
      return 7;
    }
    puVar19 = (____u8)(puVar8 + 1);
    *puVar8 = 0;
    if (uVar21 == 0) {
      uVar22 = 0;
    }
    else {
      uVar22 = (ulong)uVar21;
      memcpyFast(puVar19,param_2,uVar22);
    }
    puVar1 = puVar19 + uVar22;
    puVar1[0] = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    puVar1[3] = 0;
    local_74 = local_74 & 0xffffffbf;
    goto LAB_010e59a8;
  }
  uVar22 = (ulong)(uVar21 + 8);
  uVar11 = (ulong)uVar21;
  if (uVar21 < 8) {
    uVar13 = 0;
LAB_010e5cfc:
    lVar20 = uVar11 - uVar13;
    pcVar23 = param_2 + uVar13;
    do {
      if (*pcVar23 == 0x26) {
        uVar22 = uVar22 + 1;
      }
      lVar20 = lVar20 + -1;
      pcVar23 = pcVar23 + 1;
    } while (lVar20 != 0);
  }
  else if (uVar21 < 0x20) {
    uVar16 = 0;
LAB_010e5c64:
    lVar24 = 0;
    lVar25 = 0;
    lVar26 = 0;
    lVar27 = 0;
    lVar28 = 0;
    lVar29 = 0;
    lVar30 = 0;
    uVar13 = uVar11 & 0x3ffffff8;
    lVar20 = uVar16 - uVar13;
    pcVar23 = param_2 + uVar16;
    do {
      uVar9 = *(undefined8 *)pcVar23;
      lVar20 = lVar20 + 8;
      bVar33 = -((char)((ulong)uVar9 >> 8) == '&');
      bVar34 = -((char)((ulong)uVar9 >> 0x18) == '&');
      bVar35 = -((char)((ulong)uVar9 >> 0x28) == '&');
      bVar36 = -((char)((ulong)uVar9 >> 0x38) == '&');
      lVar29 = lVar29 + ((ulong)CONCAT14(bVar36,(uint)(byte)-((char)((ulong)uVar9 >> 0x30) == '&'))
                        & 0xffffff01);
      lVar30 = lVar30 + ((ulong)bVar36 & 0xffffff01);
      lVar27 = lVar27 + ((ulong)CONCAT14(bVar34,(uint)(byte)-((char)((ulong)uVar9 >> 0x10) == '&'))
                        & 0xffffff01);
      lVar28 = lVar28 + ((ulong)bVar34 & 0xffffff01);
      uVar22 = uVar22 + ((ulong)((uint6)CONCAT14(bVar33,(uint)CONCAT12(bVar33,(ushort)(byte)-((char)
                                                  uVar9 == '&'))) & 0xffff0000ffff) & 0xffffff01);
      lVar24 = lVar24 + ((ulong)bVar33 & 0xffffff01);
      lVar25 = lVar25 + ((ulong)((uint6)CONCAT14(bVar35,(uint)CONCAT12(bVar35,(ushort)(byte)-((char)
                                                  ((ulong)uVar9 >> 0x20) == '&'))) & 0xffff0000ffff)
                        & 0xffffff01);
      lVar26 = lVar26 + ((ulong)bVar35 & 0xffffff01);
      pcVar23 = pcVar23 + 8;
    } while (lVar20 != 0);
    uVar22 = uVar22 + lVar25 + lVar27 + lVar29 + lVar24 + lVar26 + lVar28 + lVar30;
    if (uVar13 != uVar11) goto LAB_010e5cfc;
  }
  else {
    lVar25 = 0;
    lVar20 = 0;
    lVar24 = 0;
    lVar32 = 0;
    lVar37 = 0;
    lVar40 = 0;
    lVar41 = 0;
    lVar28 = 0;
    lVar29 = 0;
    pcVar23 = param_2 + 0x10;
    lVar30 = 0;
    lVar31 = 0;
    lVar26 = 0;
    lVar27 = 0;
    uVar16 = uVar11 & 0x3fffffe0;
    lVar46 = 0;
    lVar47 = 0;
    lVar42 = 0;
    lVar43 = 0;
    lVar52 = 0;
    lVar53 = 0;
    lVar38 = 0;
    lVar39 = 0;
    lVar54 = 0;
    lVar55 = 0;
    lVar48 = 0;
    lVar49 = 0;
    lVar50 = 0;
    lVar51 = 0;
    lVar44 = 0;
    lVar45 = 0;
    lVar56 = 0;
    lVar57 = 0;
    uVar13 = uVar11 & 0x3fffffe0;
    do {
      uVar58 = *(undefined8 *)(pcVar23 + -8);
      uVar9 = *(undefined8 *)(pcVar23 + -0x10);
      uVar65 = *(undefined8 *)(pcVar23 + 8);
      uVar61 = *(undefined8 *)pcVar23;
      uVar16 = uVar16 - 0x20;
      pcVar23 = pcVar23 + 0x20;
      bVar33 = -((char)((ulong)uVar9 >> 8) == '&');
      bVar34 = -((char)((ulong)uVar9 >> 0x18) == '&');
      bVar35 = -((char)((ulong)uVar9 >> 0x28) == '&');
      bVar36 = -((char)((ulong)uVar58 >> 8) == '&');
      bVar59 = -((char)((ulong)uVar58 >> 0x28) == '&');
      bVar60 = -((char)((ulong)uVar58 >> 0x38) == '&');
      bVar62 = -((char)((ulong)uVar61 >> 8) == '&');
      bVar63 = -((char)((ulong)uVar61 >> 0x28) == '&');
      bVar64 = -((char)((ulong)uVar61 >> 0x38) == '&');
      bVar66 = -((char)((ulong)uVar65 >> 0x18) == '&');
      bVar67 = -((char)((ulong)uVar65 >> 0x28) == '&');
      lVar26 = lVar26 + ((ulong)((uint6)CONCAT14(bVar59,(uint)CONCAT12(bVar59,(ushort)(byte)-((char)
                                                  ((ulong)uVar58 >> 0x20) == '&'))) & 0xffff0000ffff
                                ) & 0xffffff01);
      lVar27 = lVar27 + ((ulong)bVar59 & 0xffffff01);
      lVar46 = lVar46 + ((ulong)CONCAT14(bVar60,(uint)(byte)-((char)((ulong)uVar58 >> 0x30) == '&'))
                        & 0xffffff01);
      lVar47 = lVar47 + ((ulong)bVar60 & 0xffffff01);
      lVar30 = lVar30 + (ulong)(-((char)((ulong)uVar58 >> 0x10) == '&') & 1);
      lVar31 = lVar31 + (ulong)(-((char)((ulong)uVar58 >> 0x18) == '&') & 1);
      lVar40 = lVar40 + (ulong)(-((char)((ulong)uVar9 >> 0x30) == '&') & 1);
      lVar41 = lVar41 + (ulong)(-((char)((ulong)uVar9 >> 0x38) == '&') & 1);
      lVar28 = lVar28 + ((ulong)((uint6)CONCAT14(bVar36,(uint)CONCAT12(bVar36,(ushort)(byte)-((char)
                                                  uVar58 == '&'))) & 0xffff0000ffff) & 0xffffff01);
      lVar29 = lVar29 + ((ulong)bVar36 & 0xffffff01);
      lVar20 = lVar20 + ((ulong)((uint6)CONCAT14(bVar35,(uint)CONCAT12(bVar35,(ushort)(byte)-((char)
                                                  ((ulong)uVar9 >> 0x20) == '&'))) & 0xffff0000ffff)
                        & 0xffffff01);
      lVar24 = lVar24 + ((ulong)bVar35 & 0xffffff01);
      lVar32 = lVar32 + ((ulong)CONCAT14(bVar34,(uint)(byte)-((char)((ulong)uVar9 >> 0x10) == '&'))
                        & 0xffffff01);
      lVar37 = lVar37 + ((ulong)bVar34 & 0xffffff01);
      uVar22 = uVar22 + ((ulong)((uint6)CONCAT14(bVar33,(uint)CONCAT12(bVar33,(ushort)(byte)-((char)
                                                  uVar9 == '&'))) & 0xffff0000ffff) & 0xffffff01);
      lVar25 = lVar25 + ((ulong)bVar33 & 0xffffff01);
      lVar48 = lVar48 + (ulong)(-((char)uVar65 == '&') & 1);
      lVar49 = lVar49 + (ulong)(-((char)((ulong)uVar65 >> 8) == '&') & 1);
      lVar56 = lVar56 + (ulong)(-((char)((ulong)uVar65 >> 0x30) == '&') & 1);
      lVar57 = lVar57 + (ulong)(-((char)((ulong)uVar65 >> 0x38) == '&') & 1);
      lVar44 = lVar44 + ((ulong)((uint6)CONCAT14(bVar67,(uint)CONCAT12(bVar67,(ushort)(byte)-((char)
                                                  ((ulong)uVar65 >> 0x20) == '&'))) & 0xffff0000ffff
                                ) & 0xffffff01);
      lVar45 = lVar45 + ((ulong)bVar67 & 0xffffff01);
      lVar54 = lVar54 + ((ulong)CONCAT14(bVar64,(uint)(byte)-((char)((ulong)uVar61 >> 0x30) == '&'))
                        & 0xffffff01);
      lVar55 = lVar55 + ((ulong)bVar64 & 0xffffff01);
      lVar50 = lVar50 + ((ulong)CONCAT14(bVar66,(uint)(byte)-((char)((ulong)uVar65 >> 0x10) == '&'))
                        & 0xffffff01);
      lVar51 = lVar51 + ((ulong)bVar66 & 0xffffff01);
      lVar52 = lVar52 + (ulong)(-((char)((ulong)uVar61 >> 0x10) == '&') & 1);
      lVar53 = lVar53 + (ulong)(-((char)((ulong)uVar61 >> 0x18) == '&') & 1);
      lVar42 = lVar42 + ((ulong)((uint6)CONCAT14(bVar62,(uint)CONCAT12(bVar62,(ushort)(byte)-((char)
                                                  uVar61 == '&'))) & 0xffff0000ffff) & 0xffffff01);
      lVar43 = lVar43 + ((ulong)bVar62 & 0xffffff01);
      lVar38 = lVar38 + ((ulong)((uint6)CONCAT14(bVar63,(uint)CONCAT12(bVar63,(ushort)(byte)-((char)
                                                  ((ulong)uVar61 >> 0x20) == '&'))) & 0xffff0000ffff
                                ) & 0xffffff01);
      lVar39 = lVar39 + ((ulong)bVar63 & 0xffffff01);
    } while (uVar16 != 0);
    uVar22 = lVar42 + uVar22 + lVar48 + lVar28 + lVar38 + lVar20 + lVar44 + lVar26 +
             lVar52 + lVar32 + lVar50 + lVar30 + lVar54 + lVar40 + lVar56 + lVar46 +
             lVar43 + lVar25 + lVar49 + lVar29 + lVar39 + lVar24 + lVar45 + lVar27 +
             lVar53 + lVar37 + lVar51 + lVar31 + lVar55 + lVar41 + lVar57 + lVar47;
    if (uVar13 != uVar11) {
      uVar16 = uVar13;
      if ((uVar21 & 0x18) == 0) goto LAB_010e5cfc;
      goto LAB_010e5c64;
    }
  }
  iVar4 = sqlite3_initialize();
  if ((iVar4 != 0) || (puVar8 = (undefined4 *)sqlite3Malloc(uVar22), puVar8 == (undefined4 *)0x0)) {
    return 7;
  }
  local_74 = local_74 | 0x40;
  puVar19 = (____u8)(puVar8 + 1);
  *puVar8 = 0;
  if ((param_2[5] != 0x2f) || (param_2[6] != 0x2f)) {
    uVar22 = 5;
LAB_010e5da0:
    iVar15 = 0;
    iVar4 = 0;
    do {
      lVar20 = (long)iVar4;
      uVar11 = uVar22 & 0xffffffff;
      pcVar23 = puVar19 + lVar20;
LAB_010e5dc0:
      iVar17 = (int)uVar11;
      bVar33 = param_2[iVar17];
      if ((bVar33 == 0) || (bVar33 == 0x23)) {
        if (iVar15 == 1) {
          *pcVar23 = 0;
          lVar20 = (long)(iVar4 + 1);
        }
        pcVar23 = puVar19 + lVar20;
        pcVar23[0] = 0;
        pcVar23[1] = 0;
        pcVar23[2] = 0;
        pcVar23[3] = 0;
        uVar7 = strlen(puVar19);
        pcVar23 = puVar19 + (uVar7 & 0x3fffffff) + 1;
        if (*pcVar23 != 0) goto LAB_010e5fa0;
        goto LAB_010e59a8;
      }
      uVar21 = iVar17 + 1;
      uVar22 = (ulong)uVar21;
      if (((bVar33 != 0x25) ||
          (bVar34 = param_2[(int)uVar21], ((byte)sqlite3CtypeMap[bVar34] >> 3 & 1) == 0)) ||
         (bVar35 = (param_2 + iVar17)[2], ((byte)sqlite3CtypeMap[bVar35] >> 3 & 1) == 0)) {
        if (iVar15 == 1) {
          if ((bVar33 == 0x3d) || (bVar33 == 0x26)) {
            if (pcVar23[-1] != 0) {
              if (bVar33 == 0x26) {
                iVar4 = iVar4 + 1;
                bVar33 = 0;
                *pcVar23 = 0;
                lVar20 = (long)iVar4;
                iVar15 = 1;
              }
              else {
                bVar33 = 0;
                iVar15 = 2;
              }
              goto LAB_010e5ee4;
            }
            pcVar18 = param_2 + (int)uVar21;
            while( true ) {
              uVar11 = (ulong)((int)uVar11 + 1);
              iVar15 = 1;
              if ((*pcVar18 == 0) || (*pcVar18 == 0x23)) goto LAB_010e5dc0;
              if (pcVar18[-1] == 0x26) break;
              pcVar18 = pcVar18 + 1;
            }
            iVar15 = 1;
            goto LAB_010e5dc0;
          }
        }
        else {
          if (((iVar15 != 0) || (bVar33 != 0x3f)) && ((iVar15 != 2 || (bVar33 != 0x26))))
          goto LAB_010e5ee4;
          bVar33 = 0;
        }
        iVar15 = 1;
        goto LAB_010e5ee4;
      }
      uVar11 = (ulong)(iVar17 + 3U);
      uVar2 = ((uint)(int)(char)(bVar35 << 1) >> 7 & 0xfffffff9) + (uint)bVar35 & 0xf;
      uVar21 = (((uint)(int)(char)(bVar34 << 1) >> 7 & 9) + (uint)bVar34) * 0x10;
      bVar33 = (byte)uVar2 | (byte)uVar21;
      if (!(uVar2 != 0 || (uVar21 & 0xff) != 0)) {
        pcVar18 = param_2 + (int)(iVar17 + 3U);
        while( true ) {
          cVar3 = *pcVar18;
          if (((cVar3 == 0) || (cVar3 == 0x23)) || ((iVar15 == 0 && (cVar3 == 0x3f)))) break;
          if (iVar15 == 1) {
            if ((cVar3 == 0x26) || (cVar3 == 0x3d)) break;
          }
          else if ((iVar15 == 2) && (cVar3 == 0x26)) break;
          uVar11 = (ulong)((int)uVar11 + 1);
          pcVar18 = pcVar18 + 1;
        }
        goto LAB_010e5dc0;
      }
      uVar22 = uVar11;
LAB_010e5ee4:
      iVar4 = iVar4 + 1;
      puVar19[lVar20] = bVar33;
    } while( true );
  }
  lVar20 = 0;
  cVar3 = param_2[7];
  while ((cVar3 != 0 && (cVar3 != 0x2f))) {
    lVar20 = lVar20 + 1;
    cVar3 = (param_2 + 7)[lVar20];
  }
  uVar22 = lVar20 + 7;
  if ((int)uVar22 == 0x10) {
    if (*(long *)(param_2 + 7) == 0x736f686c61636f6c && param_2[0xf] == 0x74) {
      uVar22 = 0x10;
      goto LAB_010e5da0;
    }
  }
  else if ((int)uVar22 == 7) goto LAB_010e5da0;
  uVar9 = sqlite3_mprintf("invalid uri authority: %.*s",lVar20,param_2 + 7);
  goto LAB_010e59c4;
LAB_010e5fa0:
  do {
    uVar7 = strlen(pcVar23);
    uVar21 = (uint)uVar7 & 0x3fffffff;
    pcVar18 = pcVar23 + (uVar7 & 0x3fffffff) + 1;
    uVar7 = strlen(pcVar18);
    if (uVar21 == 5) {
      if (*(int *)pcVar23 == 0x68636163 && pcVar23[4] == 0x65) {
        pcVar14 = "cache";
        local_78 = 0x60000;
        local_8c = 0xfff9ffff;
        ppuVar12 = &sqlite3ParseUri_aCacheMode;
LAB_010e606c:
        pcVar23 = *ppuVar12;
        if (pcVar23 != (c_char *)0x0) {
          while( true ) {
            uVar10 = strlen(pcVar23);
            if (((((uint)uVar10 ^ (uint)uVar7) & 0x3fffffff) == 0) &&
               (cVar6 = bcmp(pcVar18,pcVar23,uVar7 & 0x3fffffff), cVar6 == 0)) break;
            pcVar23 = ppuVar12[2];
            ppuVar12 = ppuVar12 + 2;
            if (pcVar23 == (c_char *)0x0) goto LAB_010e60e8;
          }
          uVar21 = *(uint *)(ppuVar12 + 1);
          if (uVar21 != 0) {
            if ((int)(uVar21 & 0xffffff7f) <= (int)local_78) {
              local_74 = uVar21 | local_8c & local_74;
              goto LAB_010e5f90;
            }
            uVar9 = sqlite3_mprintf("%s mode not allowed: %s",pcVar14,pcVar18);
            uVar5 = 3;
            goto LAB_010e59c8;
          }
        }
LAB_010e60e8:
        uVar9 = sqlite3_mprintf("no such %s mode: %s",pcVar14,pcVar18);
        uVar5 = 1;
        goto LAB_010e59c8;
      }
    }
    else if (uVar21 == 4) {
      if (*(int *)pcVar23 == 0x65646f6d) {
        local_78 = local_74 & 0x87;
        pcVar14 = "access";
        local_8c = 0xffffff78;
        ppuVar12 = &sqlite3ParseUri_aOpenMode;
        goto LAB_010e606c;
      }
    }
    else if ((uVar21 == 3) && (*(short *)pcVar23 == 0x6676 && pcVar23[2] == 0x73)) {
      param_1 = pcVar18;
    }
LAB_010e5f90:
    pcVar23 = pcVar18 + (uVar7 & 0x3fffffff) + 1;
  } while (*pcVar23 != 0);
LAB_010e59a8:
  iVar4 = sqlite3_initialize();
  lVar20 = vfsList;
  if (iVar4 == 0) {
    if ((param_1 != (c_char *)0x0) && (vfsList != 0)) {
      do {
        iVar4 = strcmp((char *)param_1,*(char **)(lVar20 + 0x18));
        if (iVar4 == 0) {
          *param_4 = lVar20;
          uVar5 = 0;
          goto LAB_010e5a50;
        }
        lVar20 = *(long *)(lVar20 + 0x10);
      } while (lVar20 != 0);
      goto LAB_010e59b0;
    }
    *param_4 = vfsList;
    if (lVar20 != 0) {
      uVar5 = 0;
      goto LAB_010e5a50;
    }
  }
  else {
LAB_010e59b0:
    *param_4 = 0;
  }
  uVar9 = sqlite3_mprintf("no such vfs: %s",param_1);
LAB_010e59c4:
  uVar5 = 1;
LAB_010e59c8:
  *param_6 = uVar9;
  for (puVar19 = puVar19 + -4;
      (((puVar19[3] != 0 || (puVar19[2] != 0)) || (puVar19[1] != 0)) || (*puVar19 != 0));
      puVar19 = puVar19 + -1) {
  }
  if (sqlite3Config != 0) {
    iVar4 = (*DAT_01118580)(puVar19);
    sqlite3Stat = sqlite3Stat - iVar4;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar19);
  puVar19 = (____u8)0x0;
LAB_010e5a50:
  *param_3 = local_74;
  *param_5 = puVar19;
  return uVar5;
}

